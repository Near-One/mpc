use serde::{Deserialize, Serialize};

use crate::SignatureRequest;

const PREFIX: &str = "EVENT_JSON:";
const STANDARD: &str = "pq-signer";
const VERSION: &str = "1.0.0";
const SIGNATURE_REQUEST: &str = "signature_request";

/// A contract event in the format of NEP-297.
#[derive(Serialize, Deserialize)]
struct Event<T> {
    standard: String,
    version: String,
    event: String,
    data: T,
}

impl SignatureRequest {
    pub fn to_log(&self) -> String {
        let event = Event {
            standard: STANDARD.to_string(),
            version: VERSION.to_string(),
            event: SIGNATURE_REQUEST.to_string(),
            data: self,
        };
        let json = serde_json::to_string(&event).expect("a request should serialize");
        format!("{PREFIX}{json}")
    }

    /// Returns `None` for other logs, and an error for a request that this version does not
    /// understand.
    pub fn from_log(log: &str) -> Result<Option<Self>, serde_json::Error> {
        let Some(event) = log
            .strip_prefix(PREFIX)
            .and_then(|json| serde_json::from_str::<Event<serde_json::Value>>(json).ok())
            .filter(|event| event.standard == STANDARD && event.event == SIGNATURE_REQUEST)
        else {
            return Ok(None);
        };
        serde_json::from_value(event.data).map(Some)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::{Delivery, SignatureDigest, SignatureScheme};
    use rstest::rstest;

    fn request() -> SignatureRequest {
        SignatureRequest {
            id: 7,
            caller: "bridge.near".parse().unwrap(),
            path: "treasury".to_string(),
            scheme: SignatureScheme::BonsaiZcash,
            digests: vec![SignatureDigest::new([2; 32])],
            delivery: Delivery::Http,
        }
    }

    #[test]
    fn to_log__should_keep_its_wire_format() {
        // Given
        let request = request();

        // When
        let log = request.to_log();

        // Then
        let digest = "02".repeat(32);
        assert_eq!(
            log,
            format!(
                r#"EVENT_JSON:{{"standard":"pq-signer","version":"1.0.0","event":"signature_request","data":{{"id":7,"caller":"bridge.near","path":"treasury","scheme":"bonsai_zcash","digests":["{digest}"],"delivery":"http"}}}}"#
            )
        );
    }

    #[test]
    fn from_log__should_return_the_logged_request() {
        // Given
        let log = request().to_log();

        // When
        let parsed = SignatureRequest::from_log(&log).unwrap();

        // Then
        assert_eq!(parsed, Some(request()));
    }

    #[rstest]
    #[case::text("signed something".to_string())]
    #[case::other_standard(request().to_log().replace("pq-signer", "nep171"))]
    #[case::other_event(request().to_log().replace("signature_request", "other"))]
    fn from_log__should_ignore_other_logs(#[case] log: String) {
        assert_eq!(SignatureRequest::from_log(&log).unwrap(), None);
    }

    #[rstest]
    #[case::scheme("bonsai_zcash", "future_scheme")]
    #[case::delivery("http", "future_delivery")]
    fn from_log__should_report_an_unknown(#[case] known: &str, #[case] unknown: &str) {
        // Given
        let log = request().to_log().replace(known, unknown);

        // When
        let result = SignatureRequest::from_log(&log);

        // Then
        result.unwrap_err();
    }
}
