//! Sends results to the configured HTTP endpoint.

use std::time::Duration;

use anyhow::{Context as _, ensure};
use bonsai_signer_interface::{IDENTITY_SIGNATURE_HEADER, SignerPush, identity_signature_payload};
use reqwest::{Client, Url, header::CONTENT_TYPE, redirect};

use crate::keys::SessionKeys;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub struct HttpPusher {
    client: Client,
}

impl HttpPusher {
    pub fn new() -> anyhow::Result<Self> {
        let client = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(redirect::Policy::none())
            .build()
            .context("failed to create the HTTP client")?;
        Ok(Self { client })
    }

    /// Succeeds only if the endpoint accepts the result with a 2xx status. The response body is
    /// ignored, so the endpoint cannot influence the signer.
    pub async fn push(
        &self,
        url: &Url,
        keys: &SessionKeys,
        push: &SignerPush,
    ) -> anyhow::Result<()> {
        let body = serde_json::to_vec(push).context("failed to serialize the result")?;
        let signature = keys.sign_with_identity(&identity_signature_payload(&body));
        let response = self
            .client
            .post(url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(IDENTITY_SIGNATURE_HEADER, hex::encode(signature))
            .body(body)
            .send()
            .await
            // The URL can contain an access token.
            .map_err(reqwest::Error::without_url)
            .context("failed to send the result")?;
        ensure!(
            response.status().is_success(),
            "the endpoint answered with status {}",
            response.status()
        );
        Ok(())
    }
}
