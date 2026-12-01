use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ED25519, SanType,
};
use sha2::{Digest, Sha256};

/// Internal Ed25519 Root CA for runner mTLS certificates (`/var/lib/rci/ca/`).
pub struct InternalCa {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub ca_cert_der: Vec<u8>,
}

impl InternalCa {
    pub fn generate() -> Result<Self> {
        let params = ca_params()?;
        let key_pair = KeyPair::generate_for(&PKCS_ED25519)?;
        let cert = params.self_signed(&key_pair)?;
        Ok(Self {
            ca_cert_pem: cert.pem(),
            ca_key_pem: key_pair.serialize_pem(),
            ca_cert_der: cert.der().to_vec(),
        })
    }

    pub fn save_to_dir(&self, ca_dir: &Path) -> Result<()> {
        fs::create_dir_all(ca_dir)?;
        let cert_path = ca_dir.join("ca.crt.pem");
        let key_path = ca_dir.join("ca.key.pem");
        fs::write(&cert_path, &self.ca_cert_pem)?;
        fs::write(&key_path, &self.ca_key_pem)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    pub fn load_from_dir(ca_dir: &Path) -> Result<Self> {
        let ca_cert_pem = fs::read_to_string(ca_dir.join("ca.crt.pem"))
            .context("failed to read ca.crt.pem")?;
        let ca_key_pem = fs::read_to_string(ca_dir.join("ca.key.pem"))
            .context("failed to read ca.key.pem")?;
        let der = pem_to_der(&ca_cert_pem)?;
        Ok(Self {
            ca_cert_pem,
            ca_key_pem,
            ca_cert_der: der,
        })
    }

    pub fn issue_runner_cert(
        &self,
        runner_id: &str,
        san_hosts: &[String],
    ) -> Result<IssuedCertBundle> {
        let ca_key = KeyPair::from_pem(&self.ca_key_pem)?;
        let ca_cert = ca_params()?.self_signed(&ca_key)?;

        let mut params = CertificateParams::new(san_hosts.to_vec())?;
        params.is_ca = IsCa::NoCa;
        params
            .distinguished_name
            .push(DnType::CommonName, runner_id);
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        if san_hosts.is_empty() {
            params
                .subject_alt_names
                .push(SanType::DnsName("localhost".try_into()?));
        }

        let leaf_key = KeyPair::generate_for(&PKCS_ED25519)?;
        let leaf_cert = params.signed_by(&leaf_key, &ca_cert, &ca_key)?;
        let fp = format!("sha256:{}", hex::encode(Sha256::digest(leaf_cert.der())));

        Ok(IssuedCertBundle {
            cert_pem: leaf_cert.pem(),
            key_pem: leaf_key.serialize_pem(),
            ca_cert_pem: self.ca_cert_pem.clone(),
            fingerprint: fp,
        })
    }

    pub fn fingerprint(&self) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(&self.ca_cert_der)))
    }
}

fn ca_params() -> Result<CertificateParams> {
    let mut params = CertificateParams::new(vec!["rci-root-ca.local".to_string()])?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
        .distinguished_name
        .push(DnType::CommonName, "Raspberry CI Internal Ed25519 Root CA");
    Ok(params)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IssuedCertBundle {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub fingerprint: String,
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body)?;
    Ok(der)
}
