use sauce::format::Date;

/// The reply to `check`: whether the provider takes the token.
#[derive(Debug)]
pub enum Check {
    /// The provider takes the token, and says when it expires if it knows.
    Works {
        expires: Option<Date>,
        /// What finds the token at the provider later, when the reply names it, for the `ref` of the issuer fact.
        reference: Option<String>,
    },
    Refused,
}
