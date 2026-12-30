use serde::Deserialize;

use std::{fmt::Display, str::FromStr};

pub fn deserialize_u64<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: FromStr + serde::Deserialize<'de>,
    <T as FromStr>::Err: Display,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNum<T> {
        String(String),
        Num(T),
    }

    match StringOrNum::<T>::deserialize(deserializer)? {
        StringOrNum::String(s) => s.parse().map_err(serde::de::Error::custom),
        StringOrNum::Num(n) => Ok(n),
    }
}

#[cfg(any(
    feature = "tuic",
    feature = "naive",
    feature = "ssh",
    feature = "shadowquic"
))]
/// Reads text such as a password that YAML takes for a number if unquoted. The
/// text is the decimal form: `0x1f` needs quotes to stay as it is.
pub fn deserialize_text<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: From<String> + Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged, expecting = "expected a string")]
    enum Text<T> {
        Number(u64),
        Text(T),
    }
    Ok(match Text::deserialize(deserializer)? {
        Text::Number(n) => n.to_string().into(),
        Text::Text(text) => text,
    })
}
