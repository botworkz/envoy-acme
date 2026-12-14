use async_trait::async_trait;
use instant_acme::{
    Account, AuthorizationState, AuthorizationStatus, ChallengeType, NewOrder, Order, OrderState,
    Problem,
};

/// What an order needs of an authorization.
///
/// instant-acme lends its own for as long as the order is borrowed, and it can't be made in a
/// test, so this is a copy.
#[derive(Debug)]
pub(crate) struct Authorization {
    pub(crate) domain: String,
    pub(crate) status: AuthorizationStatus,
    pub(crate) challenges: Vec<Challenge>,
}

/// A challenge of an [`Authorization`].
#[derive(Debug)]
pub(crate) struct Challenge {
    pub(crate) r#type: ChallengeType,
    pub(crate) url: String,
    /// Empty if the CA sent none, as for a type which has none.
    pub(crate) token: String,
    pub(crate) error: Option<Problem>,
}

impl From<&AuthorizationState> for Authorization {
    fn from(state: &AuthorizationState) -> Self {
        let challenge = |c: &instant_acme::Challenge| Challenge {
            r#type: c.r#type.clone(),
            url: c.url.clone(),
            token: c.token.clone(),
            error: c.error.clone(),
        };
        Self {
            // Without the `*.` of a wildcard, as before.
            domain: state.identifier().identifier.authorized(false).to_string(),
            status: state.status,
            challenges: state.challenges.iter().map(challenge).collect(),
        }
    }
}

#[async_trait]
pub(crate) trait AcmeAccount: Send + Sync {
    async fn new_order(
        &self,
        req: &NewOrder<'_>,
    ) -> Result<Box<dyn AcmeOrder + Send>, instant_acme::Error>;
}

#[async_trait]
pub(crate) trait AcmeOrder: Send {
    async fn authorizations(&mut self) -> Result<Vec<Authorization>, instant_acme::Error>;
    /// Returns the key-authorization string for an HTTP-01 challenge.
    ///
    /// The trait returns `String` rather than `instant_acme::KeyAuthorization`
    /// so mock implementations can supply test values without going through
    /// the SDK type (which has no public constructor, and is made from a
    /// handle which borrows the order).
    fn key_authorization(&self, challenge: &Challenge) -> String;
    async fn set_challenge_ready(&mut self, url: &str) -> Result<(), instant_acme::Error>;
    async fn refresh(&mut self) -> Result<&OrderState, instant_acme::Error>;
    async fn finalize(&mut self, csr_der: &[u8]) -> Result<(), instant_acme::Error>;
    async fn certificate(&mut self) -> Result<Option<String>, instant_acme::Error>;
}

pub(crate) struct RealAcmeAccount<'a>(pub(crate) &'a Account);

pub(crate) struct RealAcmeOrder {
    order: Order,
    /// Of the account's key: the second half of a key authorization (RFC 8555 §8.1).
    key_thumbprint: String,
}

#[async_trait]
impl AcmeAccount for RealAcmeAccount<'_> {
    async fn new_order(
        &self,
        req: &NewOrder<'_>,
    ) -> Result<Box<dyn AcmeOrder + Send>, instant_acme::Error> {
        Ok(Box::new(RealAcmeOrder {
            order: self.0.new_order(req).await?,
            key_thumbprint: self.0.key_thumbprint().to_owned(),
        }))
    }
}

#[async_trait]
impl AcmeOrder for RealAcmeOrder {
    async fn authorizations(&mut self) -> Result<Vec<Authorization>, instant_acme::Error> {
        let mut found = Vec::new();
        let mut authorizations = self.order.authorizations();
        while let Some(authz) = authorizations.next().await {
            found.push(Authorization::from(&*authz?));
        }
        Ok(found)
    }

    fn key_authorization(&self, challenge: &Challenge) -> String {
        format!("{}.{}", challenge.token, self.key_thumbprint)
    }

    async fn set_challenge_ready(&mut self, url: &str) -> Result<(), instant_acme::Error> {
        // The order has these since `authorizations`, so this asks the CA for nothing.
        let mut authorizations = self.order.authorizations();
        while let Some(authz) = authorizations.next().await {
            let mut authz = authz?;
            let Some(found) = authz.challenges.iter().find(|c| c.url == url) else {
                continue;
            };
            let r#type = found.r#type.clone();
            // instant-acme only gives a handle for the first challenge of a type. A CA offers
            // one of each, and with another this fails rather than answer the wrong one.
            match authz.challenge(r#type) {
                Some(mut challenge) if challenge.url == url => return challenge.set_ready().await,
                _ => continue,
            }
        }
        Err(instant_acme::Error::Str("no challenge with this URL"))
    }

    async fn refresh(&mut self) -> Result<&OrderState, instant_acme::Error> {
        self.order.refresh().await
    }

    async fn finalize(&mut self, csr_der: &[u8]) -> Result<(), instant_acme::Error> {
        self.order.finalize_csr(csr_der).await
    }

    async fn certificate(&mut self) -> Result<Option<String>, instant_acme::Error> {
        self.order.certificate().await
    }
}
