// SPDX-License-Identifier: GPL-2.0-or-later
// SA semantics ported from kernel_netlink_ipsec.c (Martin Willi,
// Tobias Brunner and contributors; Copyright secunet Security Networks AG).
// Packet layouts and serialization are supplied by netlink-packet-xfrm.
use super::{
    iptfs,
    netlink::{Message, Netlink, NlFamily, NlmF, Reply},
};
use crate::error::{invalid, is_missing, missing, unsupported};
use crate::policy::{Policies, PolicyKernel};
use crate::rpc_api::{DscpCopy, EncryptionAlgorithm, IntegrityAlgorithm, KernelFeatures};
use crate::sa::{ObservedSa, SaHandle as _, SaKernel, SaSpec, SaState, SaUsage, Sas};
use crate::{backend::rpc_selector, model::*, rpc_api as rpc};
use netlink_packet_core::{DefaultNla, Emitable, Nla, NlasIterator, Parseable};
use netlink_packet_xfrm::{self as packet, XfrmAttrs as Attr, XfrmMessage};
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    io,
};

// Linux 6.10 added this attribute; use the packet crate's extension mechanism
// until it has a dedicated variant. Values are XFRM_SA_DIR_IN/OUT.
const SA_DIR: u16 = 33;
const ESP: u8 = libc::IPPROTO_ESP as u8;
pub const NEWSA: u16 = packet::XFRM_MSG_NEWSA;

pub(super) fn monotonic_use_time(time: u64) -> io::Result<u64> {
    if time == 0 {
        return Ok(0);
    }
    // XFRM reports Unix seconds; strongSwan expects CLOCK_MONOTONIC seconds.
    let monotonic = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_secs();
    Ok((monotonic.tv_sec as u64)
        .saturating_sub(wall.saturating_sub(time))
        .max(1))
}
pub(super) fn message(flags: NlmF, value: &XfrmMessage) -> Message {
    Message::new(value.message_type(), flags, value)
}
pub(super) fn host(family: u16, address: packet::Address, port: u16) -> io::Result<Endpoint> {
    let ip = match family as i32 {
        libc::AF_INET => address.to_ipv4().into(),
        libc::AF_INET6 => address.to_ipv6().into(),
        _ => return Err(invalid()),
    };
    Ok(Endpoint::new(ip, port))
}
pub(super) fn id_attrs(mark: Mark, if_id: u32) -> Vec<Attr> {
    let mut attrs = Vec::new();
    if mark.mask != 0 {
        attrs.push(Attr::Mark(packet::Mark {
            value: mark.value,
            mask: mark.mask,
        }));
    }
    if if_id != 0 {
        attrs.push(Attr::IfId(if_id));
    }
    attrs
}
fn direction(inbound: bool) -> Attr {
    Attr::Other(DefaultNla::new(SA_DIR, vec![if inbound { 1 } else { 2 }]))
}
fn sa_id(id: &SaId) -> packet::UserSaId {
    packet::UserSaId {
        daddr: packet::Address::from_ip(&id.dst.address),
        spi: id.spi,
        family: id.dst.family(),
        proto: id.proto,
    }
}
fn sa_reply(reply: &Reply) -> io::Result<packet::state::ModifyMessage> {
    packet::state::ModifyMessage::parse(reply.payload.as_slice()).map_err(io::Error::other)
}
pub(super) fn selector_ts(selector: &packet::Selector, source: bool) -> io::Result<Ts> {
    let (address, prefix, port, mask) = if source {
        (
            &selector.saddr,
            selector.prefixlen_s,
            selector.sport,
            selector.sport_mask,
        )
    } else {
        (
            &selector.daddr,
            selector.prefixlen_d,
            selector.dport,
            selector.dport_mask,
        )
    };
    let (port, mask) =
        if [libc::IPPROTO_ICMP as u8, libc::IPPROTO_ICMPV6 as u8].contains(&selector.proto) {
            (
                (selector.sport << 8) | selector.dport,
                if selector.sport_mask | selector.dport_mask != 0 {
                    u16::MAX
                } else {
                    0
                },
            )
        } else {
            (port, mask)
        };
    Ts::from_subnet(
        host(selector.family, *address, 0)?,
        prefix,
        selector.proto,
        port & mask,
        (port & mask) | !mask,
    )
}
fn algorithm(name: &str) -> io::Result<[u8; packet::XFRM_ALG_NAME_LEN]> {
    if name.is_empty()
        || name.len() >= packet::XFRM_ALG_NAME_LEN
        || !name.is_ascii()
        || name.contains('\0')
    {
        return Err(unsupported());
    }
    let mut bytes = [0; packet::XFRM_ALG_NAME_LEN];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    Ok(bytes)
}
fn enc_algorithm(id: EncryptionAlgorithm) -> Option<(&'static str, Option<u32>)> {
    Some(match id {
        EncryptionAlgorithm::Des => ("des", None),
        EncryptionAlgorithm::TripleDes => ("des3_ede", None),
        EncryptionAlgorithm::Cast => ("cast5", None),
        EncryptionAlgorithm::Blowfish => ("blowfish", None),
        EncryptionAlgorithm::Null => ("cipher_null", None),
        EncryptionAlgorithm::AesCbc => ("cbc(aes)", None),
        EncryptionAlgorithm::AesCtr => ("rfc3686(ctr(aes))", None),
        EncryptionAlgorithm::AesCcmIcv8 => ("rfc4309(ccm(aes))", Some(64)),
        EncryptionAlgorithm::AesCcmIcv12 => ("rfc4309(ccm(aes))", Some(96)),
        EncryptionAlgorithm::AesCcmIcv16 => ("rfc4309(ccm(aes))", Some(128)),
        EncryptionAlgorithm::AesGcmIcv8 => ("rfc4106(gcm(aes))", Some(64)),
        EncryptionAlgorithm::AesGcmIcv12 => ("rfc4106(gcm(aes))", Some(96)),
        EncryptionAlgorithm::AesGcmIcv16 => ("rfc4106(gcm(aes))", Some(128)),
        EncryptionAlgorithm::NullAuthAesGmac => ("rfc4543(gcm(aes))", Some(128)),
        EncryptionAlgorithm::CamelliaCbc => ("cbc(camellia)", None),
        EncryptionAlgorithm::ChaCha20Poly1305 => ("rfc7539esp(chacha20,poly1305)", Some(128)),
        EncryptionAlgorithm::SerpentCbc => ("serpent", None),
        EncryptionAlgorithm::TwofishCbc => ("twofish", None),
        _ => return None,
    })
}
fn int_algorithm(id: IntegrityAlgorithm) -> Option<(&'static str, Option<u32>)> {
    Some(match id {
        IntegrityAlgorithm::HmacMd5Icv96 => ("md5", None),
        IntegrityAlgorithm::HmacSha1Icv96 => ("sha1", None),
        IntegrityAlgorithm::AesXcbcIcv96 => ("xcbc(aes)", Some(96)),
        IntegrityAlgorithm::HmacMd5Icv128 => ("hmac(md5)", Some(128)),
        IntegrityAlgorithm::HmacSha1Icv160 => ("hmac(sha1)", Some(160)),
        IntegrityAlgorithm::AesCmacIcv96 => ("cmac(aes)", Some(96)),
        IntegrityAlgorithm::HmacSha256Icv128 => ("hmac(sha256)", Some(128)),
        IntegrityAlgorithm::HmacSha384Icv192 => ("hmac(sha384)", Some(192)),
        IntegrityAlgorithm::HmacSha512Icv256 => ("hmac(sha512)", Some(256)),
        IntegrityAlgorithm::HmacSha256Icv96 => ("sha256", None),
        IntegrityAlgorithm::HmacSha256Icv256 => ("hmac(sha256)", Some(256)),
        IntegrityAlgorithm::HmacSha384Icv384 => ("hmac(sha384)", Some(384)),
        IntegrityAlgorithm::HmacSha512Icv512 => ("hmac(sha512)", Some(512)),
        _ => return None,
    })
}

fn kernel_version(release: &str) -> (u32, u32) {
    let mut parts = release.trim().split('.').map(|part| {
        part.split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|digits| digits.parse::<u32>().ok())
            .unwrap_or(0)
    });
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

pub struct LinuxSas {
    socket: Netlink,
    pub sa_dir: bool,
    pub lastused: bool,
    iptfs: rpc::IptfsConfig,
    key_hashers: [RandomState; 2],
}
impl LinuxSas {
    pub async fn new(iptfs: rpc::IptfsConfig) -> io::Result<Self> {
        // The service's ProcSubset=pid sandbox hides global /proc files.
        let uname = rustix::system::uname();
        let release = uname.release().to_str().map_err(io::Error::other)?;
        let version = kernel_version(release);
        Ok(Self {
            socket: Netlink::new(NlFamily::Xfrm).await?,
            sa_dir: version >= (6, 10),
            lastused: version >= (6, 2),
            iptfs,
            key_hashers: [RandomState::new(), RandomState::new()],
        })
    }
    fn fingerprint_key(&self, key: &mut Vec<u8>) {
        let mut digest = Vec::with_capacity(20);
        digest.extend_from_slice(&(key.len() as u32).to_le_bytes());
        for state in &self.key_hashers {
            let mut hasher = state.build_hasher();
            hasher.write(key);
            digest.extend_from_slice(&hasher.finish().to_le_bytes());
        }
        rpc::zeroize_bytes(key);
        *key = digest;
    }
    fn feature_flags(&self) -> KernelFeatures {
        KernelFeatures::ESP_V3_TFC
            | KernelFeatures::REQUIRE_UDP_ENCAPSULATION
            | KernelFeatures::POLICY_SPI
            | KernelFeatures::ACQUIRE_SEQ
            | if self.lastused {
                KernelFeatures::SA_USE_TIME
            } else {
                KernelFeatures::empty()
            }
    }
    async fn allocate_spi(
        &mut self,
        src: &Endpoint,
        dst: &Endpoint,
        proto: u8,
        min: u32,
        max: u32,
    ) -> io::Result<u32> {
        if src.family() != dst.family() || proto != ESP || min == 0 || min > max {
            return Err(invalid());
        }
        let request = XfrmMessage::AllocSpi(packet::state::AllocSpiMessage {
            spi_info: packet::UserSpiInfo {
                info: packet::UserSaInfo {
                    saddr: packet::Address::from_ip(&src.address),
                    id: packet::Id {
                        daddr: packet::Address::from_ip(&dst.address),
                        proto,
                        ..Default::default()
                    },
                    family: src.family(),
                    mode: packet::XFRM_MODE_TUNNEL,
                    ..Default::default()
                },
                min,
                max,
            },
            nlas: if self.sa_dir {
                vec![direction(true)]
            } else {
                Vec::new()
            },
        });
        for reply in self
            .socket
            .request(&message(NlmF::empty(), &request))
            .await?
        {
            if reply.kind == NEWSA {
                let sa = sa_reply(&reply)?;
                let spi = sa.user_sa_info.id.spi;
                if spi == 0 {
                    return Err(invalid());
                }
                return Ok(spi);
            }
        }
        Err(invalid())
    }
    fn sa_message(&self, id: &SaId, data: &SaConfig) -> io::Result<XfrmMessage> {
        let mode = iptfs::mode(data.mode)?;
        if data.mode == IpsecMode::Iptfs && data.tfc != 0 {
            return Err(unsupported());
        }
        // strongSwan has already jittered the rekey limits. Tunnel selectors
        // are represented by policies, not installed on the SA itself.
        let lifetime = data.lifetime.as_ref().ok_or_else(invalid)?;
        let mut flags = packet::XFRM_STATE_AF_UNSPEC;
        if !data.copy_ecn {
            flags |= packet::XFRM_STATE_NOECN;
        }
        if data.inbound && data.forward_icmp {
            flags |= packet::XFRM_STATE_ICMP;
        }
        if data.inbound && matches!(data.copy_dscp, DscpCopy::InOnly | DscpCopy::Yes) {
            flags |= packet::XFRM_STATE_DECAP_DSCP;
        }
        if !data.inbound && !data.copy_df {
            flags |= packet::XFRM_STATE_NOPMTUDISC;
        }
        if data.esn {
            flags |= packet::XFRM_STATE_ESN;
        }
        let replay = if data.inbound {
            data.replay_window
        } else {
            u32::from(data.esn && !self.sa_dir)
        };
        let info = packet::UserSaInfo {
            saddr: packet::Address::from_ip(&id.src.address),
            id: packet::Id {
                daddr: packet::Address::from_ip(&id.dst.address),
                spi: id.spi,
                proto: id.proto,
            },
            family: id.src.family(),
            mode,
            reqid: data.reqid,
            seq: data.acquire_sequence,
            flags,
            replay_window: if !data.esn && replay <= 32 {
                replay as u8
            } else {
                0
            },
            lifetime_cfg: packet::LifetimeConfig {
                soft_byte_limit: nonzero(lifetime.bytes.rekey),
                hard_byte_limit: nonzero(lifetime.bytes.life),
                soft_packet_limit: nonzero(lifetime.packets.rekey),
                hard_packet_limit: nonzero(lifetime.packets.life),
                soft_add_expires_seconds: lifetime.time.rekey,
                hard_add_expires_seconds: lifetime.time.life,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut nlas = Vec::new();
        if data.encryption.id != EncryptionAlgorithm::Undefined {
            let (name, icv) = enc_algorithm(data.encryption.id)
                .or_else(|| {
                    (!data.encryption.name.is_empty())
                        .then_some((data.encryption.name.as_str(), None))
                })
                .ok_or_else(unsupported)?;
            let alg_name = algorithm(name)?;
            let alg_key = data.encryption.key.to_vec();
            let alg_key_len = alg_key.len() as u32 * 8;
            nlas.push(match icv {
                Some(alg_icv_len) => Attr::EncryptionAlgAead(packet::AlgAead {
                    alg_name,
                    alg_key,
                    alg_key_len,
                    alg_icv_len,
                }),
                None => Attr::EncryptionAlg(packet::Alg {
                    alg_name,
                    alg_key,
                    alg_key_len,
                }),
            });
        }
        if data.integrity.id != IntegrityAlgorithm::Undefined {
            let (name, trunc) = int_algorithm(data.integrity.id)
                .or_else(|| {
                    (!data.integrity.name.is_empty())
                        .then_some((data.integrity.name.as_str(), None))
                })
                .ok_or_else(unsupported)?;
            let alg_name = algorithm(name)?;
            let alg_key = data.integrity.key.to_vec();
            let alg_key_len = alg_key.len() as u32 * 8;
            nlas.push(match trunc {
                Some(alg_trunc_len) => Attr::AuthenticationAlgTrunc(packet::AlgAuth {
                    alg_name,
                    alg_key,
                    alg_key_len,
                    alg_trunc_len,
                }),
                None => Attr::AuthenticationAlg(packet::Alg {
                    alg_name,
                    alg_key,
                    alg_key_len,
                }),
            });
        }
        if data.udp_encapsulation {
            nlas.push(Attr::EncapsulationTemplate(packet::EncapTmpl {
                encap_type: packet::UDP_ENCAP_ESPINUDP,
                encap_sport: id.src.port,
                encap_dport: id.dst.port,
                encap_oa: packet::Address::default(),
            }));
        }
        if data.output_mark.value | data.output_mark.mask != 0 {
            nlas.push(Attr::MarkVal(data.output_mark.value));
            nlas.push(Attr::MarkMask(data.output_mark.mask));
        }
        if data.tfc != 0 {
            nlas.push(Attr::TfcPadding(data.tfc));
        }
        if data.esn || replay > 32 {
            let bmp = vec![0; (replay as usize).div_ceil(32)];
            nlas.push(Attr::ReplayStateEsn(packet::ReplayEsn {
                bmp_len: bmp.len() as u32,
                oseq: 0,
                seq: 0,
                oseq_hi: 0,
                seq_hi: 0,
                replay_window: replay,
                bmp,
            }));
        }
        if !data.inbound && matches!(data.copy_dscp, DscpCopy::InOnly | DscpCopy::No) {
            nlas.push(Attr::ExtraFlags(packet::XFRM_SA_XFLAG_DONT_ENCAP_DSCP));
        }
        nlas.extend(id_attrs(id.mark, id.if_id));
        if self.sa_dir {
            nlas.push(direction(data.inbound));
        }
        if data.mode == IpsecMode::Iptfs {
            nlas.extend(iptfs::attributes(
                &self.iptfs,
                data.inbound,
                data.iptfs_dont_fragment,
            ));
        }
        let request = packet::state::ModifyMessage {
            user_sa_info: info,
            nlas,
        };
        Ok(if data.update {
            XfrmMessage::UpdateSa(request)
        } else {
            XfrmMessage::AddSa(request)
        })
    }

    async fn read(&mut self, id: &SaId) -> io::Result<packet::state::ModifyMessage> {
        self.socket
            .request(&message(
                NlmF::empty(),
                &XfrmMessage::GetSa(native_request(id)),
            ))
            .await?
            .into_iter()
            .find(|reply| reply.kind == NEWSA)
            .ok_or_else(missing)
            .and_then(|reply| sa_reply(&reply))
    }
    fn observe(
        &self,
        mut sa: packet::state::ModifyMessage,
    ) -> io::Result<ObservedSa<SaHandle, Configuration>> {
        let info = &sa.user_sa_info;
        let mut mark = Mark::default();
        let mut if_id = 0;
        for attr in &sa.nlas {
            match attr {
                Attr::IfId(value) => if_id = *value,
                Attr::Mark(value) => {
                    mark = Mark {
                        value: value.value & value.mask,
                        mask: value.mask,
                    }
                }
                _ => (),
            }
        }
        let id = SaId {
            src: host(info.family, info.saddr, 0)?,
            dst: host(info.family, info.id.daddr, 0)?,
            spi: info.id.spi,
            proto: info.id.proto,
            mark,
            if_id,
        };
        let has_transform = sa.nlas.iter().any(|attr| {
            matches!(
                attr,
                Attr::EncryptionAlg(_)
                    | Attr::EncryptionAlgAead(_)
                    | Attr::AuthenticationAlg(_)
                    | Attr::AuthenticationAlgTrunc(_)
                    | Attr::CompressionAlg(_)
            )
        });
        let state = if has_transform {
            SaState::Installed
        } else if info.seq != 0 || info.id.spi == 0 {
            SaState::Acquiring
        } else {
            SaState::Larval
        };
        let last = if self.lastused {
            sa.nlas
                .iter()
                .find_map(|attr| match attr {
                    Attr::LastUsed(value) => Some(*value),
                    _ => None,
                })
                .unwrap_or(0)
        } else {
            0
        };
        let usage = SaUsage {
            bytes: info.lifetime_cur.bytes,
            packets: info.lifetime_cur.packets,
            last_use: monotonic_use_time(last)?,
        };
        let created_at = info.lifetime_cur.add_time;
        let supported = state == SaState::Installed
            && iptfs::observed_mode(info.mode).is_some()
            && id.proto == ESP;
        // Keep static settings only. The kernel's canonical representation
        // resolves algorithm aliases/default ICV lengths at first installation.
        // Subsequent inventories never change that desired snapshot.
        sa.user_sa_info.lifetime_cur = Default::default();
        sa.user_sa_info.stats = Default::default();
        sa.user_sa_info.seq = 0;
        sa.nlas.retain_mut(|attr| match attr {
            // AUTH is a redundant compatibility copy of AUTH_TRUNC in dumps.
            Attr::AuthenticationAlg(alg) => {
                rpc::zeroize_bytes(&mut alg.alg_key);
                false
            }
            Attr::ReplayState(_)
            | Attr::LastUsed(_)
            | Attr::LifetimeBytes(_)
            | Attr::ReplayThreshold(_)
            | Attr::EventTimeThreshold(_)
            | Attr::MappingTimeThreshold(_)
            | Attr::Pad() => false,
            Attr::EncryptionAlg(alg) => {
                self.fingerprint_key(&mut alg.alg_key);
                true
            }
            Attr::EncryptionAlgAead(alg) => {
                self.fingerprint_key(&mut alg.alg_key);
                true
            }
            Attr::AuthenticationAlgTrunc(alg) => {
                self.fingerprint_key(&mut alg.alg_key);
                true
            }
            Attr::ReplayStateEsn(replay) => {
                replay.seq = 0;
                replay.oseq = 0;
                replay.seq_hi = 0;
                replay.oseq_hi = 0;
                replay.bmp.fill(0);
                true
            }
            _ => true,
        });
        sa.nlas.sort_by_key(Nla::kind);
        Ok(ObservedSa {
            handle: SaHandle(id),
            state,
            created_at,
            usage,
            config: supported.then_some(Configuration(sa)),
        })
    }
}

/// Opaque native key: unlike policies, Linux SAs have no assigned index.
/// SPI protocols use destination/SPI/protocol/family/mark; address-based
/// transforms additionally require the source address. if_id is configuration,
/// not a distinct GETSA/DELSA lookup namespace.
pub struct SaHandle(SaId);
impl crate::sa::SaHandle for SaHandle {
    fn id(&self) -> &SaId {
        &self.0
    }
}

/// Static canonical settings only; cryptographic keys are replaced with
/// per-instance keyed digests rather than retained in plaintext.
#[derive(PartialEq, Eq)]
pub struct Configuration(packet::state::ModifyMessage);

fn native_request(id: &SaId) -> packet::state::DelGetMessage {
    let mut nlas = id_attrs(id.mark, 0);
    if ![ESP, libc::IPPROTO_AH as u8, libc::IPPROTO_COMP as u8].contains(&id.proto) {
        nlas.push(Attr::SrcAddr(packet::Address::from_ip(&id.src.address)));
    }
    packet::state::DelGetMessage {
        user_sa_id: sa_id(id),
        nlas,
    }
}

impl SaKernel for LinuxSas {
    type Handle = SaHandle;
    type Config = Configuration;
    fn features(&self) -> KernelFeatures {
        self.feature_flags()
    }
    async fn allocate(
        &mut self,
        src: &Endpoint,
        dst: &Endpoint,
        proto: u8,
        min: u32,
        max: u32,
    ) -> io::Result<u32> {
        self.allocate_spi(src, dst, proto, min, max).await
    }
    async fn list(&mut self) -> io::Result<Vec<ObservedSa<SaHandle, Configuration>>> {
        // A GETSA dump takes only optional filter attributes, not the fixed
        // usersa_id record required for a single-object GETSA request.
        let replies = self
            .socket
            .request(&Message {
                kind: packet::XFRM_MSG_GETSA,
                flags: NlmF::DUMP,
                payload: Vec::new(),
            })
            .await?;
        replies
            .iter()
            .filter(|reply| reply.kind == NEWSA)
            .map(|reply| self.observe(sa_reply(reply)?))
            .collect()
    }
    async fn get(&mut self, id: &SaId) -> io::Result<ObservedSa<SaHandle, Configuration>> {
        let sa = self.read(id).await?;
        self.observe(sa)
    }
    async fn create(
        &mut self,
        spec: &SaSpec<'_>,
    ) -> io::Result<ObservedSa<SaHandle, Configuration>> {
        if spec.id.proto != ESP || spec.id.if_id == 0 {
            return Err(unsupported());
        }
        let mut request = self.sa_message(spec.id, spec.config)?;
        if spec.config.update {
            // UPDSA is only for maturation of a larval reservation. In
            // particular, never apply it to an already established SA.
            match self.get(spec.id).await {
                Ok(current) if current.state != SaState::Installed => (),
                Ok(_) => return Err(io::Error::from_raw_os_error(libc::EEXIST)),
                Err(error) if is_missing(&error) => {
                    if let XfrmMessage::UpdateSa(sa) = request {
                        request = XfrmMessage::AddSa(sa);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        match self.socket.ack(&message(NlmF::ACK, &request)).await {
            Err(error) if is_missing(&error) && spec.config.update => {
                // It may expire between GETSA and the maturation request.
                // The controller has verified this is still first installation.
                if let XfrmMessage::UpdateSa(sa) = request {
                    self.socket
                        .ack(&message(NlmF::ACK, &XfrmMessage::AddSa(sa)))
                        .await?;
                } else {
                    return Err(error);
                }
            }
            result => result?,
        }
        self.get(spec.id).await
    }
    async fn delete(&mut self, handle: &SaHandle) -> io::Result<()> {
        match self
            .socket
            .ack(&message(
                NlmF::ACK,
                &XfrmMessage::DeleteSa(native_request(handle.id())),
            ))
            .await
        {
            Err(error) if is_missing(&error) => Ok(()),
            result => result,
        }
    }
    async fn flush(&mut self) -> io::Result<()> {
        self.socket
            .ack(&message(
                NlmF::ACK,
                &XfrmMessage::FlushSa(packet::state::FlushMessage::default()),
            ))
            .await
    }
}

fn nonzero(v: u64) -> u64 {
    if v == 0 {
        u64::MAX
    } else {
        v
    }
}

/// Return the notification and the interface ID released by a hard expiry.
pub fn event<S: SaKernel, P: PolicyKernel>(
    message: &Reply,
    sas: &mut Sas<S>,
    policies: &Policies<P>,
) -> io::Result<Option<(rpc::Event, Option<u32>)>> {
    let bytes = &message.payload;
    let event = match message.kind {
        packet::XFRM_MSG_ACQUIRE => {
            let packet::AcquireMessage { acquire, nlas } =
                packet::AcquireMessage::parse(bytes.as_slice()).map_err(io::Error::other)?;
            let reqid = nlas
                .iter()
                .find_map(|attr| match attr {
                    Attr::Template(templates) => templates.first().map(|template| template.reqid),
                    _ => None,
                })
                .unwrap_or(0);
            let if_id = nlas
                .iter()
                .find_map(|attr| match attr {
                    Attr::IfId(id) => Some(*id),
                    _ => None,
                })
                .unwrap_or(0);
            if !policies.contains_reqid(if_id, reqid) {
                return Ok(None);
            }
            (
                rpc::Event::Acquire(rpc::Acquire {
                    reqid,
                    src: rpc_selector(selector_ts(&acquire.selector, true)?),
                    dst: rpc_selector(selector_ts(&acquire.selector, false)?),
                    sequence: acquire.seq,
                }),
                None,
            )
        }
        packet::XFRM_MSG_EXPIRE => {
            // ExpireMessage omits trailing attributes in this crate version.
            // Parse its typed fixed record and use the crate's NLA parser
            // for the interface ID and mark needed to identify our SA.
            let expire = packet::UserExpire::parse(bytes).map_err(io::Error::other)?;
            let sa = expire.state;
            let dst = host(sa.family, sa.id.daddr, 0)?;
            let src = host(sa.family, sa.saddr, 0)?;
            let mut mark = Mark::default();
            let mut if_id = 0;
            for nla in NlasIterator::new(&bytes[expire.buffer_len()..]) {
                let attr =
                    Attr::parse(&nla.map_err(io::Error::other)?).map_err(io::Error::other)?;
                match attr {
                    Attr::IfId(id) => if_id = id,
                    Attr::Mark(value) => {
                        mark = Mark {
                            value: value.value,
                            mask: value.mask,
                        }
                    }
                    _ => (),
                }
            }
            let id = SaId {
                src,
                dst,
                spi: sa.id.spi,
                proto: sa.id.proto,
                mark,
                if_id,
            }
            .key();
            let hard = expire.hard != 0;
            if !sas.expire(&id, hard) {
                return Ok(None);
            }
            (
                rpc::Event::Expire(rpc::Expiry {
                    protocol: sa.id.proto,
                    spi: sa.id.spi,
                    destination: dst,
                    hard,
                }),
                hard.then_some(if_id),
            )
        }
        packet::XFRM_MSG_MAPPING => {
            let mapping = packet::UserMapping::parse(bytes).map_err(io::Error::other)?;
            let spi = mapping.id.spi;
            let family = mapping.id.family;
            let dst = host(family, mapping.id.daddr, 0)?;
            if mapping.id.proto != ESP
                || !sas
                    .ids()
                    .any(|id| id.dst.address == dst.address && id.spi == spi && id.proto == ESP)
            {
                return Ok(None);
            }
            let remote = host(family, mapping.new_saddr, mapping.new_sport)?;
            (
                rpc::Event::Mapping(rpc::Mapping {
                    spi,
                    destination: dst,
                    remote,
                }),
                None,
            )
        }
        _ => return Ok(None),
    };
    Ok(Some(event))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn snapshots_ignore_packet_state_but_detect_managed_configuration_drift() {
        let backend = LinuxSas::new(Default::default()).await.unwrap();
        let sa = packet::state::ModifyMessage {
            user_sa_info: packet::UserSaInfo {
                family: libc::AF_INET as u16,
                saddr: packet::Address::from_ip(&"192.0.2.1".parse().unwrap()),
                id: packet::Id {
                    daddr: packet::Address::from_ip(&"192.0.2.2".parse().unwrap()),
                    spi: 0x10203,
                    proto: 50,
                },
                mode: packet::XFRM_MODE_TUNNEL,
                reqid: 42,
                ..Default::default()
            },
            nlas: vec![
                Attr::EncryptionAlgAead(packet::AlgAead {
                    alg_name: algorithm("rfc4106(gcm(aes))").unwrap(),
                    alg_key: vec![0xab; 20],
                    alg_key_len: 160,
                    alg_icv_len: 128,
                }),
                Attr::IfId(41),
                Attr::ReplayStateEsn(packet::ReplayEsn {
                    bmp_len: 4,
                    replay_window: 128,
                    bmp: vec![0; 4],
                    ..Default::default()
                }),
            ],
        };
        let expected = backend.observe(sa.clone()).unwrap().config;
        let stored_key = expected
            .as_ref()
            .unwrap()
            .0
            .nlas
            .iter()
            .find_map(|attr| match attr {
                Attr::EncryptionAlgAead(alg) => Some(alg.alg_key.as_slice()),
                _ => None,
            })
            .unwrap();
        assert_ne!(
            stored_key,
            [0xab_u8; 20].as_slice(),
            "audit snapshots must not retain plaintext SA keys"
        );
        let mut running = sa.clone();
        running.user_sa_info.lifetime_cur.bytes = 1000;
        running.user_sa_info.lifetime_cur.packets = 10;
        running.user_sa_info.stats.replay = 2;
        running.user_sa_info.seq = 123;
        running.nlas.push(Attr::LastUsed(0));
        running.nlas.push(Attr::ReplayThreshold(10));
        if let Attr::ReplayStateEsn(replay) = &mut running.nlas[2] {
            replay.seq = 9;
            replay.oseq = 12;
            replay.seq_hi = 1;
            replay.oseq_hi = 2;
            replay.bmp.fill(u32::MAX);
        }
        running.nlas.reverse();
        let observed = backend.observe(running).unwrap();
        assert!(observed.config == expected);
        assert_eq!(observed.usage.packets, 10);
        for mutation in 0..6 {
            let mut drifted = sa.clone();
            match mutation {
                0 => drifted.user_sa_info.reqid += 1,
                1 => drifted.user_sa_info.flags ^= packet::XFRM_STATE_NOECN,
                2 => drifted.user_sa_info.lifetime_cfg.hard_add_expires_seconds = 100,
                3 => {
                    if let Attr::EncryptionAlgAead(algorithm) = &mut drifted.nlas[0] {
                        algorithm.alg_key[0] = 1;
                    }
                }
                4 => {
                    if let Attr::ReplayStateEsn(replay) = &mut drifted.nlas[2] {
                        replay.replay_window = 64;
                    }
                }
                _ => drifted.nlas.push(Attr::MarkVal(999)),
            }
            assert!(backend.observe(drifted).unwrap().config != expected);
        }
    }

    #[test]
    fn kernel_version_parses_standard_and_rc_releases() {
        assert_eq!(kernel_version("6.14.0"), (6, 14));
        assert_eq!(kernel_version("6.14-rc1"), (6, 14));
        assert_eq!(kernel_version("6.12.118+deb13-amd64"), (6, 12));
        assert_eq!(kernel_version("6.2-custom"), (6, 2));
        assert_eq!(kernel_version("5.15"), (5, 15));
        assert_eq!(kernel_version(""), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mapping_event_decodes_kernel_wire_format_and_filters_untracked_sas() {
        struct MockHandle(SaId);
        impl crate::sa::SaHandle for MockHandle {
            fn id(&self) -> &SaId {
                &self.0
            }
        }
        struct MockSaKernel;
        impl SaKernel for MockSaKernel {
            type Handle = MockHandle;
            type Config = ();
            fn features(&self) -> KernelFeatures {
                KernelFeatures::empty()
            }
            async fn allocate(
                &mut self,
                _: &Endpoint,
                _: &Endpoint,
                _: u8,
                _: u32,
                _: u32,
            ) -> io::Result<u32> {
                unimplemented!()
            }
            async fn list(&mut self) -> io::Result<Vec<ObservedSa<Self::Handle, Self::Config>>> {
                unimplemented!()
            }
            async fn get(
                &mut self,
                _: &SaId,
            ) -> io::Result<ObservedSa<Self::Handle, Self::Config>> {
                unimplemented!()
            }
            async fn create(
                &mut self,
                spec: &SaSpec<'_>,
            ) -> io::Result<ObservedSa<Self::Handle, Self::Config>> {
                Ok(ObservedSa {
                    handle: MockHandle(spec.id.key()),
                    state: SaState::Installed,
                    config: Some(()),
                    created_at: 1,
                    usage: SaUsage::default(),
                })
            }
            async fn delete(&mut self, _: &Self::Handle) -> io::Result<()> {
                unimplemented!()
            }
            async fn flush(&mut self) -> io::Result<()> {
                unimplemented!()
            }
        }
        struct MockPolicyHandle;
        impl crate::policy::PolicyHandle for MockPolicyHandle {
            fn id(&self) -> Option<&crate::policy::PolicyKey> {
                None
            }
        }
        struct MockPolicyKernel;
        impl PolicyKernel for MockPolicyKernel {
            type Handle = MockPolicyHandle;
            async fn list(
                &mut self,
            ) -> io::Result<Vec<crate::policy::ObservedPolicy<Self::Handle>>> {
                unimplemented!()
            }
            async fn get(
                &mut self,
                _: &crate::policy::PolicyKey,
            ) -> io::Result<crate::policy::ObservedPolicy<Self::Handle>> {
                unimplemented!()
            }
            async fn create(&mut self, _: &crate::policy::PolicySpec) -> io::Result<Self::Handle> {
                unimplemented!()
            }
            async fn update(
                &mut self,
                _: &Self::Handle,
                _: &crate::policy::PolicySpec,
            ) -> io::Result<()> {
                unimplemented!()
            }
            async fn delete(&mut self, _: &Self::Handle) -> io::Result<()> {
                unimplemented!()
            }
        }

        let id = SaId {
            src: Endpoint::new("192.0.2.1".parse().unwrap(), 13000),
            dst: Endpoint::new("192.0.2.2".parse().unwrap(), 13000),
            spi: 0x10203,
            proto: ESP,
            mark: Mark::default(),
            if_id: 41,
        };
        let config = SaConfig {
            reqid: 42,
            acquire_sequence: 0,
            mode: IpsecMode::Tunnel,
            src_selectors: None,
            dst_selectors: None,
            interface: None,
            encryption: rpc::Algorithm {
                id: EncryptionAlgorithm::AesGcmIcv16,
                name: String::new(),
                key: vec![0; 20],
            },
            integrity: rpc::Algorithm {
                id: IntegrityAlgorithm::Undefined,
                name: String::new(),
                key: Vec::new(),
            },
            lifetime: None,
            replay_window: 128,
            ipcomp: IpcompTransform::None,
            cpi: 0,
            cpu: u32::MAX,
            hw_offload: HwOffload::No,
            security_label: None,
            esn: true,
            udp_encapsulation: true,
            output_mark: Mark::default(),
            tfc: 0,
            copy_df: true,
            copy_ecn: true,
            copy_dscp: DscpCopy::OutOnly,
            iptfs_dont_fragment: false,
            forward_icmp: false,
            initiator: false,
            inbound: true,
            update: false,
        };
        let mut sas = Sas::new(MockSaKernel);
        let policies = Policies::new(MockPolicyKernel);
        let mut payload = vec![0u8; 64];
        let header = sa_id(&id);
        assert_eq!(header.buffer_len(), 24);
        header.emit(&mut payload[..24]);
        payload[44..48].copy_from_slice(&[192, 0, 2, 99]);
        payload[62..64].copy_from_slice(&45001u16.to_be_bytes());
        let reply = Reply {
            kind: packet::XFRM_MSG_MAPPING,
            payload,
        };
        assert_eq!(event(&reply, &mut sas, &policies).unwrap(), None);
        sas.install(&id, &config).await.unwrap();
        assert_eq!(
            event(&reply, &mut sas, &policies).unwrap(),
            Some((
                rpc::Event::Mapping(rpc::Mapping {
                    spi: 0x10203,
                    destination: Endpoint::new("192.0.2.2".parse().unwrap(), 0),
                    remote: Endpoint::new("192.0.2.99".parse().unwrap(), 45001),
                }),
                None,
            ))
        );
    }
}
