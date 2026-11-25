use crate::format::Date;

#[derive(Debug)]
pub enum Check {
    Works {
        expires: Option<Date>,
        reference: Option<String>,
    },
    Refused,
}
