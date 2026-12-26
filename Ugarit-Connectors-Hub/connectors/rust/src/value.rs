use crate::Error;

/// A value of a parameter or a result. DECIMAL, DATE and TIMESTAMP values are text.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Double(f64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Value {
    pub fn is_null(&self) -> bool {
        *self == Value::Null
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Double(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Text(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(value) => Some(value),
            _ => None,
        }
    }

    fn literal(&self) -> Result<String, Error> {
        // Without the space, "-?" with a negative number would start a comment.
        let number = |text: String| if text.starts_with('-') { format!(" {text}") } else { text };
        Ok(match self {
            Value::Null => "NULL".into(),
            Value::Bool(value) => if *value { "TRUE" } else { "FALSE" }.into(),
            Value::Int(value) => number(value.to_string()),
            Value::Double(value) if value.is_finite() => number(format!("{value:e}")),
            Value::Double(_) => return Err(Error::driver("NaN and infinity cannot be stored")),
            Value::Text(value) => format!("'{}'", value.replace('\'', "''")),
            Value::Bytes(value) => format!("X'{}'", value.iter().map(|byte| format!("{byte:02x}")).collect::<String>()),
        })
    }
}

macro_rules! from {
    ($($type:ty => $variant:ident),*) => {
        $(impl From<$type> for Value {
            fn from(value: $type) -> Self {
                Value::$variant(value.into())
            }
        })*
    };
}
from!(bool => Bool, i64 => Int, i32 => Int, i16 => Int, i8 => Int, u32 => Int, u16 => Int, u8 => Int, f64 => Double, f32 => Double,
      &str => Text, String => Text, &[u8] => Bytes, Vec<u8> => Bytes);

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Value::Null, Into::into)
    }
}

/// Puts the parameters in place of the question marks outside of quotes and comments.
pub(crate) fn bind(sql: &str, parameters: &[Value]) -> Result<String, Error> {
    let mut out = String::with_capacity(sql.len() + parameters.len() * 8);
    let mut used = 0;
    let mut rest = sql;
    while let Some(first) = rest.chars().next() {
        let length = match first {
            // A doubled quote ends one quoted part and starts the next.
            '\'' | '"' => rest[1..].find(first).map_or(rest.len(), |at| at + 2),
            '-' if rest.starts_with("--") => rest.find(['\r', '\n']).unwrap_or(rest.len()),
            '/' if rest.starts_with("/*") => rest[2..].find("*/").map_or(rest.len(), |at| at + 4),
            '?' => {
                if let Some(value) = parameters.get(used) {
                    out.push_str(&value.literal()?);
                }
                used += 1;
                rest = &rest[1..];
                continue;
            }
            _ => first.len_utf8(),
        };
        out.push_str(&rest[..length]);
        rest = &rest[length..];
    }
    if used != parameters.len() {
        return Err(Error::driver(format!("The statement has {used} parameters, but {} were given", parameters.len())));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_only_real_parameters() {
        let sql = "SELECT '?''?', \"?\", é -? /* ? */ -- ?\n, ?";
        let got = bind(sql, &[Value::Int(-3), "it's".into()]).unwrap();
        assert_eq!(got, "SELECT '?''?', \"?\", é - -3 /* ? */ -- ?\n, 'it''s'");
        assert!(bind("?", &[]).is_err());
        assert!(bind("", &[Value::Null]).is_err());
        assert!(bind("?", &[Value::Double(f64::NAN)]).is_err());
        assert_eq!(bind("'open ?", &[]).unwrap(), "'open ?");
    }
}
