//! Compatibility settings for older SSH servers.

use std::borrow::Cow;

/// Returns a `russh` algorithm preference list that keeps modern algorithms
/// first, then falls back to older names still needed by legacy appliances and
/// old OpenSSH/dropbear installs.
pub fn legacy_friendly_preferred() -> russh::Preferred {
    russh::Preferred {
        kex: Cow::Borrowed(&[
            russh::kex::CURVE25519,
            russh::kex::CURVE25519_PRE_RFC_8731,
            russh::kex::DH_G16_SHA512,
            russh::kex::DH_G14_SHA256,
            russh::kex::ECDH_SHA2_NISTP256,
            russh::kex::ECDH_SHA2_NISTP384,
            russh::kex::ECDH_SHA2_NISTP521,
            russh::kex::DH_G14_SHA1,
            russh::kex::DH_G1_SHA1,
            russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
            russh::kex::EXTENSION_SUPPORT_AS_SERVER,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        key: Cow::Borrowed(&[
            russh::keys::key::ED25519,
            russh::keys::key::ECDSA_SHA2_NISTP256,
            russh::keys::key::ECDSA_SHA2_NISTP384,
            russh::keys::key::ECDSA_SHA2_NISTP521,
            russh::keys::key::RSA_SHA2_256,
            russh::keys::key::RSA_SHA2_512,
            russh::keys::key::SSH_RSA,
        ]),
        cipher: Cow::Borrowed(&[
            russh::cipher::CHACHA20_POLY1305,
            russh::cipher::AES_256_GCM,
            russh::cipher::AES_256_CTR,
            russh::cipher::AES_192_CTR,
            russh::cipher::AES_128_CTR,
            russh::cipher::AES_256_CBC,
            russh::cipher::AES_192_CBC,
            russh::cipher::AES_128_CBC,
            russh::cipher::TRIPLE_DES_CBC,
        ]),
        mac: Cow::Borrowed(&[
            russh::mac::HMAC_SHA512_ETM,
            russh::mac::HMAC_SHA256_ETM,
            russh::mac::HMAC_SHA512,
            russh::mac::HMAC_SHA256,
            russh::mac::HMAC_SHA1_ETM,
            russh::mac::HMAC_SHA1,
        ]),
        compression: russh::Preferred::DEFAULT.compression,
    }
}

/// OpenSSH options that append legacy algorithms instead of replacing the
/// user's/system defaults. These are used only for interactive PTY sessions,
/// which are backed by the system `ssh` binary rather than `russh`.
pub const OPENSSH_LEGACY_OPTIONS: &[&str] = &[
    "-o",
    "HostKeyAlgorithms=+ssh-rsa",
    "-o",
    "PubkeyAcceptedKeyTypes=+ssh-rsa",
    "-o",
    "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
    "-o",
    "Ciphers=+aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc",
    "-o",
    "MACs=+hmac-sha1-etm@openssh.com,hmac-sha1",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn position<T: AsRef<str>>(items: &[T], name: &str) -> usize {
        items
            .iter()
            .position(|item| item.as_ref() == name)
            .expect("algorithm should be advertised")
    }

    #[test]
    fn russh_preferences_keep_modern_kex_before_legacy_fallbacks() {
        let preferred = legacy_friendly_preferred();

        assert!(
            position(&preferred.kex, "curve25519-sha256")
                < position(&preferred.kex, "diffie-hellman-group1-sha1")
        );
        assert!(
            position(&preferred.kex, "diffie-hellman-group14-sha256")
                < position(&preferred.kex, "diffie-hellman-group14-sha1")
        );
    }

    #[test]
    fn russh_preferences_include_legacy_host_keys_and_ciphers() {
        let preferred = legacy_friendly_preferred();

        assert!(preferred.key.iter().any(|name| name.as_ref() == "ssh-rsa"));
        assert!(preferred
            .cipher
            .iter()
            .any(|name| name.as_ref() == "aes128-cbc"));
        assert!(preferred
            .cipher
            .iter()
            .any(|name| name.as_ref() == "3des-cbc"));
        assert!(preferred
            .mac
            .iter()
            .any(|name| name.as_ref() == "hmac-sha1"));
    }

    #[test]
    fn openssh_options_append_legacy_algorithms() {
        let joined = OPENSSH_LEGACY_OPTIONS.join(" ");

        assert!(joined.contains("HostKeyAlgorithms=+ssh-rsa"));
        assert!(joined.contains("KexAlgorithms=+diffie-hellman-group14-sha1"));
        assert!(joined.contains("diffie-hellman-group1-sha1"));
        assert!(joined.contains("Ciphers=+aes256-cbc"));
        assert!(joined.contains("MACs=+hmac-sha1"));
    }
}
