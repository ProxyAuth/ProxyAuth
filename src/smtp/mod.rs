// Module inception is intentional: `smtp::smtp` is the SMTP client,
// `smtp::template` the message templates.
#[allow(clippy::module_inception)]
pub mod smtp;
pub mod template;
