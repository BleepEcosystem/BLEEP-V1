// Stub for Transaction and QuantumSecure
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Transaction {
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub id: u64,
}

pub struct QuantumSecure;
impl QuantumSecure {
    pub fn new() -> Result<Self, String> {
        Ok(Self)
    }
}
