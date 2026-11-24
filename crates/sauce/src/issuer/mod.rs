//! Plugins that know how a provider issues a token, as "Issuers" in `spec/design.md` says.
//!
//! A plugin is one module with one type that implements [`Plugin`], and one entry in [`PLUGINS`].
//! It answers `describe` and `inspect` with no network, and `check` with a request to the fixed API host of its provider.
//! A plugin with a credential also answers `make`, `update` and `revoke` with requests to that host.
//! A plugin with a link also answers `redeem`, which turns the code that the page of the link shows into a token.

mod check;
mod cloudflare;
mod cloudflare_api;
mod cloudflare_settings;
mod crates_io_token;
mod declaration;
mod discord_bot_token;
mod github_pat;
mod home_assistant;
mod http;
pub mod input;
mod make;
mod mattermost;
mod npm_token;
mod openrouter;
mod openrouter_api;
mod openrouter_settings;
mod order;
mod telegram_bot_token;
mod timestamp;

pub use check::Check;
pub use declaration::{Declaration, SecretSetting};
pub use http::RequestError;
pub use input::{Address, Input, InputKey, Inputs, Role};
pub use make::{Link, Made, Plan, Redeemed};
pub use order::{IssuerError, order, resolve};

use std::fmt;

use crate::color::Brand;

use sauce::format::{Date, Name, Value};

/// The built-in plugins, one entry each.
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

/// A declaration that its plugin cannot use, with the reason that the plugin gives.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct DeclarationError(String);

/// The reply to `describe`: what the token is, and how to make it by hand.
pub struct Description {
    /// What the token is, after "<name> is", such as "a fine-grained GitHub token for v3xlabs, for 90 days".
    pub summary: String,
    /// The steps that make the token by hand, in order.
    pub steps: Vec<String>,
}

/// Why a record can have no `ref`, with the page where a person changes or deletes the token.
pub struct NoReference {
    /// The reason, as a sentence.
    pub reason: &'static str,
    /// The page of the provider.
    pub page: &'static str,
}

/// A request that asks an address what answers there, such as "Mattermost 11.10.0".
pub type UrlCheck = fn(&Address) -> Result<String, RequestError>;

/// The credential that makes, changes and revokes tokens, in the words of the provider.
#[derive(Clone, Copy, Debug)]
pub struct Credential {
    /// What the prompt calls it, such as "Cloudflare API token".
    pub label: &'static str,
    /// Which one it must be, after "with", such as "an API Tokens Edit token".
    pub kind: &'static str,
    /// The page where a person makes one, when the provider has one at a fixed address.
    pub page: Option<&'static str>,
}

/// What one plugin knows about how its provider issues a token.
pub trait Plugin: Sync {
    /// The `type` of the declarations that the plugin answers for.
    fn r#type(&self) -> &'static str;

    /// The color of the provider, which its host and its type have on a terminal, as the table in "Terminal output" of `spec/design.md` lists.
    fn brand(&self) -> Brand;

    /// The keys of a declaration where the plugin reads the value of another secret.
    fn reads(&self) -> &'static [InputKey] {
        &[]
    }

    /// What the token of secret `name` is and how to make it by hand, or why the declaration does not work.
    ///
    /// `inputs` has the values at the keys of [`Plugin::reads`], or none when the manifests are checked.
    fn describe(
        &self,
        name: &Name,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Description, DeclarationError>;

    /// Why `value` cannot be a token of this plugin, from its shape.
    fn inspect(&self, value: &Value) -> Result<(), &'static str>;

    /// The date that the token says it stops working, read from `value` with no network.
    fn expires(&self, _: &Value) -> Option<Date> {
        None
    }

    /// The host that [`Plugin::check`] sends a value to, and the only one, or `None` for a provider with no check.
    ///
    /// It is the fixed API host of the plugin, or for a self-hosted provider the host of the `url` input, which passed the check of its role.
    fn host(&self, _inputs: &Inputs<'_>) -> Option<String> {
        None
    }

    /// The base address of the provider that one credential serves, with scheme, host, port and path, so that `sauce rotate` asks for one credential per base address and never shares one between two of them.
    fn base(&self, inputs: &Inputs<'_>) -> Option<String> {
        self.host(inputs)
    }

    /// Whether the plugin has a [`Plugin::check`], which then has a [`Plugin::host`] for the inputs of a declaration, so that `sauce check` skips the others before it opens a value.
    fn checks(&self) -> bool {
        false
    }

    /// Asks the provider whether it takes `value`, which [`Plugin::inspect`] passed.
    ///
    /// `inputs` has the values at the keys of [`Plugin::reads`], such as the address of the provider.
    /// `sauce` asks only a plugin that has a [`Plugin::host`].
    fn check(&self, _value: &Value, _inputs: &Inputs<'_>) -> Result<Check, RequestError> {
        unreachable!(
            "the {} plugin has no host, so sauce never asks it to check",
            self.r#type()
        )
    }

    /// The request that asks an address, which a declaration reads as its `url` input, what answers there, such as "Mattermost 11.10.0", or `None` for a plugin that does not check an address.
    ///
    /// The request carries no value but the address, and `sauce` sends it only when it may use the network.
    fn check_url(&self) -> Option<UrlCheck> {
        None
    }

    /// The credential in the words of the provider, or `None` when only a person makes a token.
    ///
    /// A plugin with a credential has a [`Plugin::host`], and sends the credential there only.
    fn credential(&self) -> Option<Credential> {
        None
    }

    /// The bytes of the longest token that the provider makes by API, which the declared bound must hold, for a plugin with a [`Plugin::credential`].
    fn longest(&self) -> Option<usize> {
        None
    }

    /// Makes the token of secret `name` with `credential`, as the declaration says.
    ///
    /// `sauce` asks only a plugin that has a [`Plugin::credential`].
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

    /// Whether the provider at the address of `inputs` can give a token a new value in place with [`Plugin::roll`], which `sauce rotate` says before it asks.
    ///
    /// This is the one probe of the provider for a roll, so [`Plugin::roll`] needs none.
    fn can_roll(&self, _inputs: &Inputs<'_>) -> Result<bool, RequestError> {
        Ok(false)
    }

    /// Gives the token that `reference` finds a new value in place, which ends the old value at once.
    ///
    /// `sauce` asks only a plugin whose [`Plugin::can_roll`] said yes for the same inputs.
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

    /// Whether the plugin has a [`Plugin::link`], which `sauce set` asks before it builds one.
    fn links(&self) -> bool {
        false
    }

    /// A page of the provider where a person makes the token of secret `name` with no credential.
    ///
    /// The page shows a code, and [`Plugin::redeem`] turns the code into the token with the verifier of the [`Link`].
    /// The link is built with no network, from a declaration that `describe` passed.
    /// A plugin with a link has a [`Plugin::host`], and sends the code and the verifier there only.
    /// `sauce` asks only a plugin whose [`Plugin::links`] is true.
    fn link(&self, _name: &Name, _declaration: &Declaration, _inputs: &Inputs<'_>) -> Link {
        unreachable!(
            "the {} plugin has no link, so sauce never asks it for one",
            self.r#type()
        )
    }

    /// Turns the `code` that the page of a [`Plugin::link`] showed into the token, with the `verifier` of that link.
    ///
    /// `sauce` asks only a plugin whose [`Plugin::links`] is true.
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

    /// The page where a person deletes a token that the plugin made, for an error about a token that no file records and that has no reference to name it by.
    fn keys_page(&self) -> Option<&'static str> {
        None
    }

    /// Why a record of this plugin can have no `ref`, and the page where a person changes or deletes such a token, for the errors of `sauce update` and `sauce revoke`; `None` when `sauce set` with a check records a `ref`.
    ///
    /// A provider that names no token in its replies to `check` and `redeem` gives a reason, and then a new `sauce set` cannot help, so the reason gives no such advice.
    fn no_reference(&self) -> Option<NoReference> {
        None
    }

    /// How `sauce update` brings a token to a changed declaration.
    ///
    /// `renew` is whether `days` differs from the lifetime that the facts of the token show.
    /// A provider that changes the token in place plans [`Plan::Api`] with `renew`, and one that fixes the expiry of a token when it makes the token plans [`Plan::New`] with `renew`.
    fn plan(&self, _renew: bool) -> Plan {
        Plan::New(format!("{} cannot update in place", self.r#type()))
    }

    /// Changes the token that `reference` finds to what the declaration says, and keeps its value.
    ///
    /// With `renew` the token expires `days` from now, and else it keeps the expiry and the status that it has at the provider.
    /// Gives the expiry date that the token has afterwards.
    /// `sauce` asks only a plugin whose [`Plugin::plan`] is [`Plan::Api`].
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

    /// Ends the token that `reference` finds, for good.
    ///
    /// `sauce` asks only a plugin that has a [`Plugin::credential`].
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
    /// The reason can quote the declaration, and it goes to a terminal, so its control characters are escaped.
    pub fn new(reason: impl fmt::Display) -> Self {
        Self(printable(&reason.to_string()))
    }
}

/// The built-in plugin of `type`.
pub fn find(r#type: &str) -> Option<&'static dyn Plugin> {
    PLUGINS
        .iter()
        .copied()
        .find(|plugin| plugin.r#type() == r#type)
}

/// `text` with each control character escaped, so that text from a declaration cannot move the cursor of a terminal.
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

    /// The contrast of WCAG between `color` and the background of `luminance`.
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

    /// The color of `index` in the 6 by 6 by 6 cube of a 256-color terminal.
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
