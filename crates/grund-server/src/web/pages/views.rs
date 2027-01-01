pub struct MessagePage<'a> {
    pub title: &'a str,
    pub text: &'a str,
    pub link_href: &'a str,
    pub link_text: &'a str,
}

pub struct VerifyPage<'a> {
    pub csrf: &'a str,
    pub token: &'a str,
    pub valid: bool,
}

pub struct ResetPage<'a> {
    pub csrf: &'a str,
    pub email: &'a str,
    pub error: &'a str,
}

pub struct ResetConfirmPage<'a> {
    pub csrf: &'a str,
    pub token: &'a str,
    pub valid: bool,
    pub error: &'a str,
    pub password_error: &'a str,
}

pub struct SessionRow {
    pub id: String,
    pub device: String,
    pub address: String,
    pub created: String,
    pub last_seen: String,
    pub current: bool,
}

pub struct SessionsPage<'a> {
    pub csrf: &'a str,
    pub sessions: &'a [SessionRow],
    pub notice: &'a str,
}

pub struct ErrorPage<'a> {
    pub title: &'a str,
    pub text: &'a str,
    pub request_id: &'a str,
}

pub struct LicensesPage<'a> {
    pub inter: &'a str,
    pub mono: &'a str,
    pub uplot: &'a str,
}
