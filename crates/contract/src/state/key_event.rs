use crate::crypto_shared::types::PublicKeyExtended;
use crate::errors::Error;
use crate::errors::KeyEventError;
use crate::errors::VoteError;
use crate::primitives::key_state::KeyEventId;
use crate::primitives::key_state::{AttemptId, EpochId};
use crate::primitives::thresholds::GovernanceThresholdParameters;
use crate::state::AuthenticatedParticipantId;
use mpc_primitives::hash::DkgTranscriptHash;
use near_mpc_contract_interface::types::{BlockCount, BlockHeight, DomainConfig, DomainId};
use near_sdk::{env, log, near};
use std::collections::BTreeSet;

/// Maintains the state for the current key generation or resharing.
#[near(serializers=[borsh])]
#[derive(Debug, Clone, PartialEq)]
pub struct KeyEvent {
    /// The epoch ID that we're generating or resharing keys for.
    epoch_id: EpochId,
    /// The domain that we're generating or resharing the key for.
    domain: DomainConfig,
    /// The participants and threshold that shall participate in the key event.
    parameters: GovernanceThresholdParameters,
    /// If exists, the current attempt to generate or reshare the key.
    instance: Option<KeyEventInstance>,
    /// The ID of the next attempt to generate or reshare the key.
    next_attempt_id: AttemptId,
}

impl KeyEvent {
    pub fn new(
        epoch_id: EpochId,
        domain: DomainConfig,
        proposed_parameters: GovernanceThresholdParameters,
    ) -> Self {
        KeyEvent {
            epoch_id,
            domain,
            parameters: proposed_parameters,
            instance: None,
            next_attempt_id: AttemptId::new(),
        }
    }

    /// Reconstruct a [`KeyEvent`] from all raw fields.
    /// Used by state migration when converting from a previous layout.
    pub fn from_raw(
        epoch_id: EpochId,
        domain: DomainConfig,
        parameters: GovernanceThresholdParameters,
        instance: Option<KeyEventInstance>,
        next_attempt_id: AttemptId,
    ) -> Self {
        KeyEvent {
            epoch_id,
            domain,
            parameters,
            instance,
            next_attempt_id,
        }
    }

    /// Start a new key event instance as the leader, if one isn't already active.
    /// The leader is always the participant with the lowest participant ID.
    pub fn start(
        &mut self,
        key_event_id: KeyEventId,
        timeout_blocks: BlockCount,
    ) -> Result<(), Error> {
        self.cleanup_if_timed_out();
        if self.instance.is_some() {
            return Err(KeyEventError::ActiveKeyEvent.into());
        }
        let expected_key_event_id =
            KeyEventId::new(self.epoch_id, self.domain.id, self.next_attempt_id);
        if key_event_id != expected_key_event_id {
            return Err(KeyEventError::KeyEventIdMismatch.into());
        }
        self.verify_leader()?;
        self.instance = Some(KeyEventInstance::new(self.next_attempt_id, timeout_blocks));
        self.next_attempt_id = self.next_attempt_id.next();
        Ok(())
    }

    /// Ensures that the signer account matches the leader participant.
    /// The leader is the one with the lowest participant ID.
    pub fn verify_leader(&self) -> Result<(), Error> {
        let signer_account_id = env::signer_account_id();
        if self
            .parameters
            .participants()
            .participants()
            .iter()
            .min_by_key(|(_, participant_id, _)| participant_id)
            .unwrap()
            .0
            != signer_account_id
        {
            return Err(VoteError::VoterNotLeader.into());
        }
        Ok(())
    }

    pub fn epoch_id(&self) -> EpochId {
        self.epoch_id
    }

    pub fn domain(&self) -> DomainConfig {
        self.domain.clone()
    }

    pub fn proposed_parameters(&self) -> &GovernanceThresholdParameters {
        &self.parameters
    }

    /// Casts a vote for `public_key` in `key_event_id`.
    /// Fails if `signer` is not a candidate, if the candidate already voted or if there is no active key event.
    /// If this vote disagrees with an earlier vote on the public key or on the transcript hash,
    /// aborts the current attempt.
    /// Otherwise, returns true iff all participants have voted for the same public key.
    pub fn vote_success(
        &mut self,
        key_event_id: &KeyEventId,
        public_key: PublicKeyExtended,
        transcript_hash: Option<DkgTranscriptHash>,
    ) -> Result<bool, Error> {
        let candidate = self.verify_vote(key_event_id)?;
        let result =
            self.instance
                .as_mut()
                .unwrap()
                .vote_success(candidate, public_key, transcript_hash)?;
        match result {
            VoteSuccessResult::Voted(count) => {
                if count == self.parameters.participants().len() {
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            VoteSuccessResult::PublicKeyDisagreement
            | VoteSuccessResult::TranscriptHashDisagreement => {
                log!("{result:?}; aborting key event instance.");
                self.instance = None;
                Ok(false)
            }
        }
    }

    /// Casts a vote to abort the current keygen instance.
    /// A new instance needs to be started later to start a new keygen attempt.
    pub fn vote_abort(&mut self, key_event_id: KeyEventId) -> Result<(), Error> {
        let candidate = self.verify_vote(&key_event_id)?;
        if self
            .instance
            .as_ref()
            .unwrap()
            .completed
            .contains(&candidate)
        {
            return Err(VoteError::VoteAlreadySubmitted.into());
        }
        self.instance = None;
        Ok(())
    }

    /// Convenience function to internally remove the current instance if it timed out.
    /// Whoever reads and parses the state must treat a timed out instance as equivalent to not
    /// having an instance at all; thus this function performs no functional change.
    fn cleanup_if_timed_out(&mut self) {
        if let Some(instance) = self.instance.as_ref()
            && !instance.active()
        {
            self.instance = None;
        }
    }

    /// Verifies that the signer is authorized to cast a vote and that the key event ID corresponds
    /// to the current generation attempt.
    fn verify_vote(
        &mut self,
        key_event_id: &KeyEventId,
    ) -> Result<AuthenticatedParticipantId, Error> {
        let candidate = AuthenticatedParticipantId::new(self.parameters.participants())?;
        self.cleanup_if_timed_out();
        let Some(instance) = self.instance.as_ref() else {
            return Err(KeyEventError::NoActiveKeyEvent.into());
        };
        if key_event_id.epoch_id != self.epoch_id
            || key_event_id.domain_id != self.domain.id
            || key_event_id.attempt_id != instance.attempt_id
        {
            return Err(KeyEventError::KeyEventIdMismatch.into());
        }
        Ok(candidate)
    }

    /// Returns the KeyEventId that identifies the current key generation or resharing attempt.
    /// It returns None if there is no active attempt (including if the attempt has timed out).
    pub fn current_key_event_id(&self) -> Option<KeyEventId> {
        let instance = self.instance.as_ref()?;
        if instance.expires_on <= env::block_height().into() {
            return None;
        }
        Some(KeyEventId::new(
            self.epoch_id,
            self.domain.id,
            instance.attempt_id,
        ))
    }

    /// Returns whether an attempt is active ()and not timed out).
    #[cfg(any(test, feature = "test-utils", feature = "dev-utils"))]
    pub fn is_active(&self) -> bool {
        self.current_key_event_id().is_some()
    }

    /// Returns the number of success votes in the current attempt (asserting that it is active).
    #[cfg(test)]
    pub fn num_completed(&self) -> usize {
        assert!(self.is_active());
        self.instance.as_ref().unwrap().completed.len()
    }

    pub fn domain_id(&self) -> DomainId {
        self.domain.id
    }
    /// Returns the current key event instance (or none)
    pub fn instance(&self) -> &Option<KeyEventInstance> {
        &self.instance
    }
    pub fn next_attempt_id(&self) -> AttemptId {
        self.next_attempt_id
    }
}

/// See KeyEventInstance::vote_success.
#[derive(Debug, PartialEq)]
enum VoteSuccessResult {
    /// Voted successfully, returning the number of votes so far.
    Voted(usize),
    /// Participants disagreed on the public key, consensus failed.
    PublicKeyDisagreement,
    /// Participants disagreed on the DKG transcript hash, consensus failed.
    TranscriptHashDisagreement,
}

/// State for a single attempt at generating or resharing a key.
#[near(serializers=[borsh])]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KeyEventInstance {
    attempt_id: AttemptId,
    /// The block in which KeyEvent::start() was called.
    started_in: BlockHeight,
    /// The block that this attempt expires on. To clarify off-by-one behavior: if the contract were
    /// called *on* or after this height, the attempt is considered no longer existent.
    expires_on: BlockHeight,
    /// The participants that voted that they successfully completed the keygen or resharing.
    completed: BTreeSet<AuthenticatedParticipantId>,
    /// The public key currently voted for. This is None iff no one has voted.
    public_key: Option<PublicKeyExtended>,
    /// `None` until a vote carries a hash. Votes without one leave it unchanged.
    transcript_hash: Option<DkgTranscriptHash>,
}

impl KeyEventInstance {
    pub fn new(attempt_id: AttemptId, timeout_blocks: BlockCount) -> Self {
        let started_in: BlockHeight = env::block_height().into();
        KeyEventInstance {
            attempt_id,
            started_in,
            expires_on: started_in + BlockCount::from(1) + timeout_blocks,
            completed: BTreeSet::new(),
            public_key: None,
            transcript_hash: None,
        }
    }
    pub fn completed(&self) -> &BTreeSet<AuthenticatedParticipantId> {
        &self.completed
    }

    pub fn active(&self) -> bool {
        self.expires_on > env::block_height().into()
    }

    pub fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }
    pub fn started_in(&self) -> BlockHeight {
        self.started_in
    }
    pub fn expires_on(&self) -> BlockHeight {
        self.expires_on
    }
    pub fn public_key(&self) -> Option<&PublicKeyExtended> {
        self.public_key.as_ref()
    }

    /// Commits the vote of `candidate` to `public_key`, returning either Voted with the number of
    /// votes already cast, or a disagreement if this vote conflicts with an earlier vote's public
    /// key or transcript hash. A vote without a transcript hash agrees with any hash.
    /// Fails if the candidate already submitted a vote.
    fn vote_success(
        &mut self,
        candidate: AuthenticatedParticipantId,
        public_key: PublicKeyExtended,
        transcript_hash: Option<DkgTranscriptHash>,
    ) -> Result<VoteSuccessResult, Error> {
        // A participant that already voted must not be able to abort the attempt.
        if self.completed.contains(&candidate) {
            return Err(VoteError::VoteAlreadySubmitted.into());
        }
        if let Some(existing_public_key) = &self.public_key {
            if existing_public_key != &public_key {
                return Ok(VoteSuccessResult::PublicKeyDisagreement);
            }
        } else {
            self.public_key = Some(public_key);
        }
        // TODO(#5637): require the transcript hash once all nodes run a release that sends it.
        if let Some(transcript_hash) = transcript_hash {
            match self.transcript_hash {
                Some(existing) if existing != transcript_hash => {
                    return Ok(VoteSuccessResult::TranscriptHashDisagreement);
                }
                _ => self.transcript_hash = Some(transcript_hash),
            }
        }
        // label candidate as complete
        self.completed.insert(candidate.clone());
        Ok(VoteSuccessResult::Voted(self.completed.len()))
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub mod tests {
    use crate::primitives::participants::ParticipantId;
    use crate::state::key_event::KeyEvent;
    use near_account_id::AccountId;

    pub use crate::tee::test_utils::Environment;

    pub fn find_leader(kes: &KeyEvent) -> (AccountId, ParticipantId) {
        let (account_id, participant_id, _) = kes
            .proposed_parameters()
            .participants()
            .participants()
            .iter()
            .min_by_key(|(_, id, _)| id)
            .unwrap();
        (account_id.clone(), *participant_id)
    }
}
