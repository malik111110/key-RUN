use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl Reply {
    pub fn success(code: &str) -> Self {
        Self {
            ok: true,
            code: code.into(),
            data: None,
        }
    }

    pub fn error(code: &str) -> Self {
        Self {
            ok: false,
            code: code.into(),
            data: None,
        }
    }

    pub fn data(code: &str, value: Value) -> Self {
        Self {
            ok: true,
            code: code.into(),
            data: Some(value),
        }
    }
}
