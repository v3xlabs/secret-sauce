mod brand;
mod check;
mod declaration;
mod http;
pub mod input;
mod make;
mod order;
mod plugins {
    pub mod cloudflare;
    pub mod crates_io_token;
    pub mod discord_bot_token;
    pub mod github_pat;
    pub mod home_assistant;
    pub mod mattermost;
    pub mod npm_token;
    pub mod openrouter;
    pub mod telegram_bot_token;
}
mod timestamp;

pub use brand::Brand;
pub use check::Check;
pub use declaration::Declaration;
pub(crate) use declaration::SecretSetting;
pub use http::RequestError;
pub use input::{Address, Input, InputKey, Inputs, Role};
pub use make::{Link, Made, Plan, Redeemed};
pub use order::order;
pub(crate) use order::{IssuerError, resolve};

use std::fmt;

use crate::format::{Date, Name, Value};
use plugins::{
    cloudflare, crates_io_token, discord_bot_token, github_pat, home_assistant, mattermost,
    npm_token, openrouter, telegram_bot_token,
};

static PLUGINS: &[&dyn Plugin] = &[
    &github_pat::GithubPat,
    &home_assistant::HomeAssistantToken,
    &npm_token::NpmToken,
    &crates_io_token::CratesIoToken,
    &telegram_bot_token::TelegramBotToken,
    &discord_bot_token::DiscordBotToken,
    &cloudflare::CloudflareToken,
    &mattermost::MattermostToken,
    &openrouter::OpenRouterKey,
];

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct DeclarationError(String);

pub struct Description {
    pub summary: String,
    pub steps: Vec<String>,
}

pub struct NoReference {
    pub reason: &'static str,
    pub page: &'static str,
}

pub(crate) type UrlCheck = fn(&Address) -> Result<String, RequestError>;

#[derive(Clone, Copy, Debug)]
pub struct Credential {
    pub label: &'static str,
    pub kind: &'static str,
    pub page: Option<&'static str>,
}

/// A provider action that `sauce set` asks about once on a terminal before its first request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Check,
    CheckUrl,
    Make,
    Redeem,
}

pub trait Plugin: Sync {
    fn r#type(&self) -> &'static str;

    fn brand(&self) -> Brand;

    fn reads(&self) -> &'static [InputKey] {
        &[]
    }

    fn describe(
        &self,
        name: &Name,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Description, DeclarationError>;

    fn inspect(&self, value: &Value) -> Result<(), &'static str>;

    /// Names every request of `action`, in the order that the plugin sends them, so one question covers them all.
    fn requests(&self, action: Action) -> &'static [&'static str];

    fn expires(&self, _: &Value) -> Option<Date> {
        None
    }

    /// `check` sends the value only to `host`.
    fn host(&self, _inputs: &Inputs<'_>) -> Option<String> {
        None
    }

    fn base(&self, inputs: &Inputs<'_>) -> Option<String> {
        self.host(inputs)
    }

    fn checks(&self) -> bool {
        false
    }

    fn check(&self, _value: &Value, _inputs: &Inputs<'_>) -> Result<Check, RequestError> {
        unreachable!(
            "the {} plugin has no host, so sauce never asks it to check",
            self.r#type()
        )
    }

    fn check_url(&self) -> Option<UrlCheck> {
        None
    }

    /// The credential is sent only to `host`.
    fn credential(&self) -> Option<Credential> {
        None
    }

    /// The declared bound must hold the longest token the provider issues.
    fn longest(&self) -> Option<usize> {
        None
    }

    fn make(
        &self,
        _credential: &Value,
        _name: &Name,
        _declaration: &Declaration,
        _inputs: &Inputs<'_>,
    ) -> Result<Made, RequestError> {
        unreachable!(
            "the {} plugin has no credential, so sauce never asks it to make a token",
            self.r#type()
        )
    }

    fn can_roll(&self, _inputs: &Inputs<'_>) -> Result<bool, RequestError> {
        Ok(false)
    }

    /// `sauce` calls it only after [`Plugin::can_roll`] said yes for the same inputs.
    fn roll(
        &self,
        _credential: &Value,
        _reference: &str,
        _declaration: &Declaration,
        _inputs: &Inputs<'_>,
    ) -> Result<Made, RequestError> {
        unreachable!(
            "the {} plugin cannot roll a token, so sauce never asks it to",
            self.r#type()
        )
    }

    fn links(&self) -> bool {
        false
    }

    /// The code and verifier go only to `host`.
    fn link(&self, _name: &Name, _declaration: &Declaration, _inputs: &Inputs<'_>) -> Link {
        unreachable!(
            "the {} plugin has no link, so sauce never asks it for one",
            self.r#type()
        )
    }

    fn redeem(
        &self,
        _code: &Value,
        _verifier: &Value,
        _inputs: &Inputs<'_>,
    ) -> Result<Redeemed, RequestError> {
        unreachable!(
            "the {} plugin has no link, so sauce never asks it to redeem a code",
            self.r#type()
        )
    }

    fn keys_page(&self) -> Option<&'static str> {
        None
    }

    fn no_reference(&self) -> Option<NoReference> {
        None
    }

    fn plan(&self, _renew: bool) -> Plan {
        Plan::New(format!("{} cannot update in place", self.r#type()))
    }

    fn update(
        &self,
        _credential: &Value,
        _reference: &str,
        _name: &Name,
        _declaration: &Declaration,
        _renew: bool,
        _inputs: &Inputs<'_>,
    ) -> Result<Option<Date>, RequestError> {
        unreachable!(
            "the {} plugin changes no token in place, so sauce never asks it to",
            self.r#type()
        )
    }

    fn revoke(
        &self,
        _credential: &Value,
        _reference: &str,
        _inputs: &Inputs<'_>,
    ) -> Result<(), RequestError> {
        unreachable!(
            "the {} plugin has no credential, so sauce never asks it to revoke a token",
            self.r#type()
        )
    }
}

impl DeclarationError {
    /// Control characters are escaped; the reason can quote the declaration.
    pub(crate) fn new(reason: impl fmt::Display) -> Self {
        Self(printable(&reason.to_string()))
    }
}

pub fn find(r#type: &str) -> Option<&'static dyn Plugin> {
    PLUGINS
        .iter()
        .copied()
        .find(|plugin| plugin.r#type() == r#type)
}

#[must_use]
pub fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            shown.extend(character.escape_default());
        } else {
            shown.push(character);
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::PLUGINS;

    fn contrast(color: [u8; 3], background: f64) -> f64 {
        let [red, green, blue] = color.map(|channel| {
            let channel = f64::from(channel) / 255.0;
            if channel <= 0.039_28 {
                channel / 12.92
            } else {
                ((channel + 0.055) / 1.055).powf(2.4)
            }
        });
        let luminance = 0.2126 * red + 0.7152 * green + 0.0722 * blue;
        (luminance.max(background) + 0.05) / (luminance.min(background) + 0.05)
    }

    fn cube(index: u8) -> [u8; 3] {
        const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
        let index = usize::from(index - 16);
        [LEVELS[index / 36], LEVELS[index / 6 % 6], LEVELS[index % 6]]
    }

    #[test]
    fn each_provider_has_its_own_color_that_reads_on_a_white_and_on_a_black_background() {
        for (at, plugin) in PLUGINS.iter().enumerate() {
            let brand = plugin.brand();
            assert!((16..232).contains(&brand.index), "{}", plugin.r#type());
            for color in [brand.rgb, cube(brand.index)] {
                for background in [0.0, 1.0] {
                    assert!(
                        contrast(color, background) >= 3.0,
                        "{} {color:?} on {background}",
                        plugin.r#type()
                    );
                }
            }
            for other in &PLUGINS[at + 1..] {
                assert_ne!(brand.rgb, other.brand().rgb, "{}", plugin.r#type());
                assert_ne!(brand.index, other.brand().index, "{}", plugin.r#type());
            }
        }
    }
}
