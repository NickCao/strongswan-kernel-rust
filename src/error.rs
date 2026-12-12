// SPDX-License-Identifier: GPL-2.0-or-later
use std::io;

pub fn invalid() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}
pub fn unsupported() -> io::Error {
    io::Error::from_raw_os_error(libc::EOPNOTSUPP)
}
pub fn missing() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOENT)
}
pub fn is_missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}
