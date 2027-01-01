//! Sign-up that waits for an admin (grund-docs design/signup-protection.md
//! §8): GRUND_SIGNUP_MODE, the requests admins accept or reject, the
//! notification they get, and verification mail for legacy account requests.

pub mod accepted;
pub mod alert;
pub mod gate;
pub mod mode;
pub mod requests;
