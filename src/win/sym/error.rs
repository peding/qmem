#[derive(Debug)]
pub enum SymError {
    SymbolNotFound(String),
    FieldNotFound(String, String),
    NotBitField(String, String),
    InvalidSegment(u16),
    TypeIndexNotFound(u32),
}

impl std::error::Error for SymError {}

impl std::fmt::Display for SymError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SymError::SymbolNotFound(symbol) => write!(f, "symbol not found: {symbol}"),
            SymError::FieldNotFound(type_name, field) => write!(f, "field not found: {type_name}.{field}"),
            SymError::NotBitField(type_name, field) => write!(f, "not a bit field: {type_name}.{field}"),
            SymError::InvalidSegment(segment) => write!(f, "invalid segment: {segment}"),
            SymError::TypeIndexNotFound(type_index) => write!(f, "type index not found: {type_index}"),
        }
    }
}