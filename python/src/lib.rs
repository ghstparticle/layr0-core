use ed25519_dalek::{Signature, VerifyingKey};
use layr0_core::identity::fingerprint::Fingerprint;
use layr0_core::identity::keypair::{
    ed25519_public_to_x25519, verify_signature as core_verify, SigningIdentity,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

#[pyclass]
struct Identity {
    inner: SigningIdentity,
}

fn value_error<E: std::fmt::Display>(err: E) -> PyErr {
    PyValueError::new_err(err.to_string())
}

#[pymethods]
impl Identity {
    #[staticmethod]
    fn generate() -> Self {
        Self {
            inner: SigningIdentity::generate(),
        }
    }

    #[staticmethod]
    fn from_base64(encoded: &str) -> PyResult<Self> {
        Ok(Self {
            inner: SigningIdentity::from_base64(encoded).map_err(value_error)?,
        })
    }

    fn to_base64(&self) -> String {
        self.inner.signing_key_base64()
    }

    #[getter]
    fn did(&self) -> String {
        self.inner.to_did_key()
    }

    #[getter]
    fn fingerprint(&self) -> String {
        Fingerprint::from_verifying_key(self.inner.verifying_key()).to_string()
    }

    #[getter]
    fn verifying_key_bytes(&self) -> Vec<u8> {
        self.inner.verifying_key_bytes().to_vec()
    }

    #[getter]
    fn x25519_public_key(&self) -> Vec<u8> {
        self.inner
            .derive_dh_keypair()
            .public_key()
            .as_bytes()
            .to_vec()
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.inner.sign(data).to_bytes().to_vec()
    }
}

#[pyfunction]
fn verify_signature(verifying_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let verifying_key: [u8; 32] = match verifying_key.try_into() {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    let signature: [u8; 64] = match signature.try_into() {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };

    let verifying_key = match VerifyingKey::from_bytes(&verifying_key) {
        Ok(key) => key,
        Err(_) => return false,
    };
    let signature = Signature::from_bytes(&signature);

    core_verify(&verifying_key, message, &signature)
}

#[pyfunction]
fn ed25519_to_x25519(ed25519_pub: &[u8]) -> Option<Vec<u8>> {
    let ed25519_pub: [u8; 32] = ed25519_pub.try_into().ok()?;
    ed25519_public_to_x25519(&ed25519_pub).map(|key| key.to_vec())
}

#[pymodule]
fn layr0(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Identity>()?;
    m.add_function(wrap_pyfunction!(verify_signature, m)?)?;
    m.add_function(wrap_pyfunction!(ed25519_to_x25519, m)?)?;
    Ok(())
}
