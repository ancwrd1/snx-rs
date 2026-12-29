//! What an IKEv2 initiator offers and asks for, and the Check Point profile of it.

use std::{net::Ipv4Addr, time::Duration};

use bytes::Bytes;

use crate::{
    error::{Context, ErrorKind, Result},
    ikev2::{
        model::{
            ConfigurationAttributeType, ConfigurationType, DhGroup, EncryptionAlgorithm, ExtendedSequenceNumbers,
            Ikev2EspProposal, IntegrityAlgorithm, NotifyType, ProtocolId, PseudoRandomFunction, SignatureHashAlgorithm,
        },
        payload::{
            ConfigurationAttribute, ConfigurationPayload, IdentificationPayload, Proposal, TrafficSelector, Transform,
        },
    },
};

pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const AUTH_TIMEOUT: Duration = Duration::from_secs(120);

/// A cipher and its key length in octets, `None` for one whose key length is fixed (3DES).
pub type EncryptionOffer = (EncryptionAlgorithm, Option<u16>);

/// One IKE SA proposal, each list in order of preference. The D-H groups are in [`Ikev2Config::dh_groups`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IkeProposal {
    /// The ciphers.
    pub encryption: Vec<EncryptionOffer>,
    /// The pseudorandom functions.
    pub prf: Vec<PseudoRandomFunction>,
    /// Empty, or [`IntegrityAlgorithm::None`] alone, when the ciphers are AEAD.
    pub integrity: Vec<IntegrityAlgorithm>,
}

/// One ESP proposal, each list in order of preference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EspProposal {
    /// The ciphers.
    pub encryption: Vec<EncryptionOffer>,
    /// Empty, or [`IntegrityAlgorithm::None`] alone, when the ciphers are AEAD.
    pub integrity: Vec<IntegrityAlgorithm>,
}

impl IkeProposal {
    pub(crate) fn offers_encryption(&self, transform: &Transform) -> bool {
        self.encryption.iter().any(|(algorithm, key_len)| {
            transform.as_encryption() == Some(*algorithm) && key_len.map(usize::from) == transform.key_len()
        })
    }

    pub(crate) fn offers_prf(&self, transform: &Transform) -> bool {
        transform.as_prf().is_some_and(|prf| self.prf.contains(&prf))
    }

    pub(crate) fn offers_integrity(&self, transform: &Transform) -> bool {
        transform
            .as_integrity()
            .is_some_and(|integrity| self.integrity.contains(&integrity))
    }
}

impl EspProposal {
    fn offers(&self, chosen: &Ikev2EspProposal) -> bool {
        let encryption = self
            .encryption
            .iter()
            .any(|offer| offer.0 == chosen.encryption && key_len(offer) == chosen.key_len);

        let integrity = match self.integrity.as_slice() {
            [] => chosen.integrity == IntegrityAlgorithm::None,
            offered => offered.contains(&chosen.integrity),
        };

        encryption && integrity
    }
}

/// The Check Point extensions to IKEv2. Their presence in [`Ikev2Config::check_point`] also makes the initiator
/// send the Check Point vendor ID, end a `KEY_ID` user name with a NUL, and ask for the CCC configuration
/// attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckPointExtensions {
    /// Announces machine authentication, in IKE_SA_INIT and in the machine's IKE_AUTH round.
    pub machine_auth_notify: Option<NotifyType>,
    /// The notifies that carry the CCC auth blob in the first IKE_AUTH request.
    pub ccc_auth_notify: Vec<NotifyType>,
}

impl Default for CheckPointExtensions {
    fn default() -> Self {
        Self {
            machine_auth_notify: Some(NotifyType::CpRaUsingMachineAuth),
            ccc_auth_notify: vec![NotifyType::CccAuth],
        }
    }
}

/// Configuration of [`crate::ikev2::service::Ikev2Service`].
///
/// The default is for a standard gateway; [`Ikev2Config::check_point`] is for a Check Point one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ikev2Config {
    /// In order of preference. AEAD and other ciphers go in separate proposals.
    pub ike_proposals: Vec<IkeProposal>,
    /// In order of preference. AEAD and other ciphers go in separate proposals.
    pub esp_proposals: Vec<EspProposal>,
    /// Offered in every IKE proposal, in order of preference. The session's group leads the offer, as the KE
    /// payload is for it; a session whose group is not listed here switches to the first that is.
    pub dh_groups: Vec<DhGroup>,
    /// Groups for a key exchange of its own (perfect forward secrecy) in every child SA but the first, in order of
    /// preference; the session's group leads if it is among them. With [`DhGroup::None`] among them the gateway may
    /// do without. When empty we offer none, and answer a gateway that asks for one with [`Self::dh_groups`].
    pub pfs_groups: Vec<DhGroup>,
    /// Our identity. `None` takes it from the credentials: the certificate's subject, or the user name as a
    /// `KEY_ID`, or our address when there is no user name. In machine authentication it is the user's.
    /// A gateway that matches certificates to identities wants the certificate's subject or an alternative name.
    pub id_i: Option<IdentificationPayload>,
    /// The identity we ask the responder to assume (RFC 7296 §1.2). A login fails if it answers with another.
    /// Without it, a responder whose certificate is validated by its issuer must have its identity in that
    /// certificate; the Check Point profile only logs when it is not.
    pub id_r: Option<IdentificationPayload>,
    /// Our side of the tunnel, which the gateway may narrow.
    pub ts_i: Vec<TrafficSelector>,
    /// The gateway's side of the tunnel, which it may narrow.
    pub ts_r: Vec<TrafficSelector>,
    /// Attributes asked for in the CFG_REQUEST; when empty, none is sent. A gateway without an address pool can
    /// refuse the child SA with INTERNAL_ADDRESS_FAILURE when asked for an address, so leave it out there.
    pub config_request: Vec<ConfigurationAttributeType>,
    /// How long an exchange may take, retransmissions included.
    pub exchange_timeout: Duration,
    /// How long the answer to an EAP response may take, which can include the user approving a login.
    pub auth_timeout: Duration,
    /// Whether to have ESP sent in UDP even with no NAT on the path, by telling the gateway that there is one.
    /// Needed by a data path that shares the IKE socket, such as [`crate::transport::EspHandler`]: without a
    /// NAT, a gateway that follows RFC 7296 §2.23 sends ESP as an IP protocol of its own.
    pub force_udp_encapsulation: bool,
    /// Whether to offer IKE fragmentation (RFC 7383). It is used only if the gateway accepts it, and over UDP.
    pub fragmentation: bool,
    /// The hashes for AUTH method 14 (RFC 7427), in order of preference: SHA-2, and `Identity` for Ed25519. When
    /// empty the method is neither offered nor used, which leaves RSA with SHA-1 and ECDSA.
    pub signature_hashes: Vec<SignatureHashAlgorithm>,
    /// Whether an RSA certificate signs with RSASSA-PSS once the gateway supports AUTH method 14. A gateway has no
    /// way to say that it does not support PSS; for one of those, this selects RSASSA-PKCS1-v1_5.
    pub rsa_pss: bool,
    /// The extensions of Check Point gateways, `None` for any other.
    pub check_point: Option<CheckPointExtensions>,
}

impl Default for Ikev2Config {
    fn default() -> Self {
        let aes_cbc = vec![
            (EncryptionAlgorithm::AesCbc, Some(32)),
            (EncryptionAlgorithm::AesCbc, Some(16)),
        ];
        let integrity = vec![
            IntegrityAlgorithm::HmacSha512_256,
            IntegrityAlgorithm::HmacSha384_192,
            IntegrityAlgorithm::HmacSha256_128,
            IntegrityAlgorithm::HmacSha1_96,
        ];

        Self {
            ike_proposals: vec![IkeProposal {
                encryption: aes_cbc.clone(),
                prf: vec![
                    PseudoRandomFunction::HmacSha512,
                    PseudoRandomFunction::HmacSha384,
                    PseudoRandomFunction::HmacSha256,
                    PseudoRandomFunction::HmacSha1,
                ],
                integrity: integrity.clone(),
            }],
            esp_proposals: vec![
                EspProposal {
                    encryption: vec![
                        (EncryptionAlgorithm::AesGcm16, Some(32)),
                        (EncryptionAlgorithm::AesGcm16, Some(16)),
                        (EncryptionAlgorithm::AesGcm12, Some(32)),
                        (EncryptionAlgorithm::AesGcm12, Some(16)),
                    ],
                    integrity: vec![IntegrityAlgorithm::None],
                },
                EspProposal {
                    encryption: aes_cbc,
                    integrity,
                },
            ],
            dh_groups: vec![
                DhGroup::Curve25519,
                DhGroup::Ecp521,
                DhGroup::Ecp384,
                DhGroup::Ecp256,
                DhGroup::Modp2048,
            ],
            pfs_groups: vec![
                DhGroup::Curve25519,
                DhGroup::Ecp521,
                DhGroup::Ecp384,
                DhGroup::Ecp256,
                DhGroup::Modp2048,
                DhGroup::None,
            ],
            id_i: None,
            id_r: None,
            // we propose everything and let the gateway narrow it
            ts_i: vec![TrafficSelector::any_ipv4()],
            ts_r: vec![TrafficSelector::any_ipv4()],
            config_request: vec![
                ConfigurationAttributeType::InternalIp4Address,
                ConfigurationAttributeType::InternalIp4Netmask,
                ConfigurationAttributeType::InternalIp4Dns,
                ConfigurationAttributeType::InternalIp4Nbns,
                ConfigurationAttributeType::InternalAddressExpiry,
            ],
            exchange_timeout: DEFAULT_TIMEOUT,
            auth_timeout: AUTH_TIMEOUT,
            force_udp_encapsulation: false,
            fragmentation: true,
            signature_hashes: vec![
                SignatureHashAlgorithm::Sha2_256,
                SignatureHashAlgorithm::Sha2_384,
                SignatureHashAlgorithm::Sha2_512,
                SignatureHashAlgorithm::Identity,
            ],
            rsa_pss: true,
            check_point: None,
        }
    }
}

impl Ikev2Config {
    /// The profile for Check Point gateways: the standard one with the algorithms older gateways still need,
    /// and the Check Point extensions.
    pub fn check_point() -> Self {
        let mut config = Self {
            check_point: Some(CheckPointExtensions::default()),
            // their client does not offer any, and signs with method 1
            signature_hashes: Vec::new(),
            dh_groups: vec![
                DhGroup::Ecp521,
                DhGroup::Ecp384,
                DhGroup::Ecp256,
                DhGroup::Modp2048,
                DhGroup::Modp1024,
            ],
            // their rekeys have only been seen without
            pfs_groups: Vec::new(),
            ..Self::default()
        };

        let triple_des = (EncryptionAlgorithm::DesEde3Cbc, None);
        config.ike_proposals[0].encryption.push(triple_des);
        config.esp_proposals[1].encryption.push(triple_des);
        config.esp_proposals[1].integrity.push(IntegrityAlgorithm::HmacMd5_96);

        config
    }

    /// Checks that everything offered can be keyed, so a mistake surfaces here and not as a failed exchange.
    pub fn validate(&self) -> Result<()> {
        self.check().map_err(|e| e.with_kind(ErrorKind::InvalidInput))
    }

    fn check(&self) -> Result<()> {
        ensure!(!self.ike_proposals.is_empty(), "No IKE proposals");
        ensure!(!self.esp_proposals.is_empty(), "No ESP proposals");
        ensure!(!self.dh_groups.is_empty(), "No D-H groups");
        ensure!(
            !self.ts_i.is_empty() && !self.ts_r.is_empty(),
            "No traffic selectors for one of the sides"
        );

        for selector in self.ts_i.iter().chain(&self.ts_r) {
            ensure!(
                TrafficSelector::any_ipv4().contains(selector),
                "Not a valid IPv4 traffic selector: {selector:?}"
            );
        }

        for id in self.id_i.iter().chain(&self.id_r) {
            id.validate().context("Invalid identity")?;
        }

        for proposal in &self.ike_proposals {
            validate_ciphers(&proposal.encryption, &proposal.integrity).context("Invalid IKE proposal")?;
            ensure!(!proposal.prf.is_empty(), "Invalid IKE proposal: no PRF");
            for prf in &proposal.prf {
                prf.to_digest_type()?;
            }
        }

        for proposal in &self.esp_proposals {
            validate_ciphers(&proposal.encryption, &proposal.integrity).context("Invalid ESP proposal")?;
        }

        for group in &self.dh_groups {
            group.to_group_type()?;
        }

        for group in self.pfs_groups.iter().filter(|group| **group != DhGroup::None) {
            group.to_group_type()?;
        }

        for hash in &self.signature_hashes {
            ensure!(hash.is_supported(), "Unsupported signature hash {hash:?}");
        }

        Ok(())
    }

    /// The offer for an IKE SA, led in each proposal by the group our KE payload is for. The SPI is empty in
    /// IKE_SA_INIT, whose header has it already, and that of the new SA in a rekey (RFC 7296 §3.3.1).
    pub(crate) fn build_ike_proposals(&self, our_group: DhGroup, spi: Bytes) -> Vec<Proposal> {
        let groups = std::iter::once(our_group)
            .chain(self.dh_groups.iter().copied().filter(|group| *group != our_group))
            .collect::<Vec<_>>();

        (1..)
            .zip(&self.ike_proposals)
            .map(|(proposal_num, proposal)| Proposal {
                proposal_num,
                protocol_id: ProtocolId::Ike,
                spi: spi.clone(),
                transforms: encryption_transforms(&proposal.encryption)
                    .chain(proposal.prf.iter().copied().map(Transform::prf))
                    .chain(proposal.integrity.iter().copied().map(Transform::integrity))
                    .chain(groups.iter().copied().map(Transform::dh_group))
                    .collect(),
            })
            .collect()
    }

    /// The IKE proposal of ours a responder's choice refers to by its number (RFC 7296 §3.3.1). With a single
    /// one there is nothing to tell apart, and the number is not held against the responder.
    pub(crate) fn offered_ike_proposal(&self, proposal_num: u8) -> Option<&IkeProposal> {
        match self.ike_proposals.as_slice() {
            [only] => Some(only),
            all => all.get(usize::from(proposal_num).checked_sub(1)?),
        }
    }

    /// The offer for a child SA. `ke_group` leads the groups when there is a KE payload; IKE_AUTH has none, and
    /// so names no groups (RFC 7296 §1.2).
    pub(crate) fn build_esp_proposals(&self, spi: u32, ke_group: Option<DhGroup>) -> Vec<Proposal> {
        let groups = ke_group.map(|ours| {
            std::iter::once(ours).chain(self.pfs_groups.iter().copied().filter(move |group| *group != ours))
        });
        let groups = groups.into_iter().flatten().collect::<Vec<_>>();

        (1..)
            .zip(&self.esp_proposals)
            .map(|(proposal_num, proposal)| Proposal {
                proposal_num,
                protocol_id: ProtocolId::Esp,
                spi: Bytes::copy_from_slice(&spi.to_be_bytes()),
                transforms: encryption_transforms(&proposal.encryption)
                    .chain(proposal.integrity.iter().copied().map(Transform::integrity))
                    .chain(groups.iter().copied().map(Transform::dh_group))
                    .chain([Transform::esn(ExtendedSequenceNumbers::None)])
                    .collect(),
            })
            .collect()
    }

    /// The group of our KE payload for a child SA, `None` to go without.
    pub(crate) fn pfs_group(&self, session_group: DhGroup) -> Option<DhGroup> {
        let mut groups = self.pfs_groups.iter().copied().filter(|group| *group != DhGroup::None);
        // the gateway is known to support the session's
        if self.pfs_groups.contains(&session_group) {
            Some(session_group)
        } else {
            groups.next()
        }
    }

    /// Whether a child SA may do without a key exchange of its own.
    pub(crate) fn pfs_is_optional(&self) -> bool {
        self.pfs_groups.is_empty() || self.pfs_groups.contains(&DhGroup::None)
    }

    pub(crate) fn offers_esp(&self, chosen: &Ikev2EspProposal) -> bool {
        self.esp_proposals.iter().any(|proposal| proposal.offers(chosen))
    }

    /// The CFG_REQUEST of the login, or `None` when there is nothing to ask for. The address is left empty for
    /// the gateway to assign.
    pub(crate) fn build_config_request(&self) -> Option<ConfigurationPayload> {
        let mut attributes = self.config_attributes();
        if self.check_point.is_some() {
            attributes.push(ConfigurationAttributeType::CccSessionCookie);
        }

        (!attributes.is_empty()).then(|| ConfigurationPayload {
            cfg_type: ConfigurationType::Request,
            attributes: attributes.into_iter().map(ConfigurationAttribute::request).collect(),
        })
    }

    /// The CFG_REQUEST that renews the lease on an address. Unlike the login's it has no CCC session cookie.
    pub(crate) fn build_renewal_request(&self, address: Ipv4Addr) -> ConfigurationPayload {
        let address = ConfigurationAttribute {
            attribute_type: ConfigurationAttributeType::InternalIp4Address,
            data: Bytes::copy_from_slice(&address.octets()),
        };

        ConfigurationPayload {
            cfg_type: ConfigurationType::Request,
            attributes: std::iter::once(address)
                .chain(
                    self.config_attributes()
                        .into_iter()
                        .filter(|attribute| *attribute != ConfigurationAttributeType::InternalIp4Address)
                        .map(ConfigurationAttribute::request),
                )
                .collect(),
        }
    }

    /// Whether every selector is within one we offered, as narrowing must leave it (RFC 7296 §2.9).
    pub(crate) fn offers_selectors(&self, initiator: bool, selectors: &[TrafficSelector]) -> bool {
        let offered = if initiator { &self.ts_i } else { &self.ts_r };
        selectors
            .iter()
            .all(|selector| offered.iter().any(|offer| offer.contains(selector)))
    }

    fn config_attributes(&self) -> Vec<ConfigurationAttributeType> {
        let mut attributes = self.config_request.clone();
        if self.check_point.is_some() {
            attributes.push(ConfigurationAttributeType::CccDomainName);
        }
        attributes
    }
}

fn encryption_transforms(offers: &[EncryptionOffer]) -> impl Iterator<Item = Transform> {
    offers
        .iter()
        .map(|(algorithm, key_len)| Transform::encryption(*algorithm, *key_len))
}

fn key_len((algorithm, key_len): &EncryptionOffer) -> usize {
    match (key_len, algorithm) {
        (Some(key_len), _) => usize::from(*key_len),
        (None, EncryptionAlgorithm::DesEde3Cbc) => 24,
        (None, _) => 0,
    }
}

/// A responder picks one transform of each type within a proposal, so an AEAD cipher next to an HMAC could be
/// answered with both (RFC 7296 §3.3).
fn validate_ciphers(encryption: &[EncryptionOffer], integrity: &[IntegrityAlgorithm]) -> Result<()> {
    ensure!(!encryption.is_empty(), "no encryption algorithm");

    for offer in encryption {
        offer.0.to_cipher_type(key_len(offer))?;
    }

    if encryption.iter().any(|(algorithm, _)| algorithm.is_aead()) {
        ensure!(
            encryption.iter().all(|(algorithm, _)| algorithm.is_aead()),
            "AEAD and other ciphers mixed"
        );
        ensure!(
            integrity.iter().all(|algorithm| *algorithm == IntegrityAlgorithm::None),
            "an AEAD cipher takes no integrity algorithm"
        );
    } else {
        ensure!(!integrity.is_empty(), "no integrity algorithm");
        for algorithm in integrity {
            algorithm.to_digest_type()?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profiles_are_valid() {
        Ikev2Config::default().validate().unwrap();
        Ikev2Config::check_point().validate().unwrap();
    }

    #[test]
    fn test_default_has_no_check_point_parts() {
        let config = Ikev2Config::default();

        assert!(config.check_point.is_none());
        assert!(!config.dh_groups.contains(&DhGroup::Modp1024));

        let request = config.build_config_request().unwrap();
        assert!(request.attributes.iter().all(|a| {
            !matches!(
                a.attribute_type,
                ConfigurationAttributeType::CccDomainName | ConfigurationAttributeType::CccSessionCookie
            )
        }));
    }

    #[test]
    fn test_unusable_offers_are_rejected() {
        type Break = fn(&mut Ikev2Config);
        let cases: [(&str, Break); 14] = [
            ("unsupported PFS group", |c| c.pfs_groups.push(DhGroup::Modp768)),
            ("SHA-1 signatures", |c| {
                c.signature_hashes.push(SignatureHashAlgorithm::Sha1)
            }),
            ("no IKE proposal", |c| c.ike_proposals.clear()),
            ("no ESP proposal", |c| c.esp_proposals.clear()),
            ("no group", |c| c.dh_groups.clear()),
            ("no selector", |c| c.ts_r.clear()),
            ("no PRF", |c| c.ike_proposals[0].prf.clear()),
            ("no integrity for CBC", |c| c.esp_proposals[1].integrity.clear()),
            ("INTEG_NONE for CBC", |c| {
                c.esp_proposals[1].integrity = vec![IntegrityAlgorithm::None]
            }),
            ("HMAC for AEAD", |c| {
                c.esp_proposals[0].integrity.push(IntegrityAlgorithm::HmacSha256_128)
            }),
            ("AEAD next to CBC", |c| {
                c.esp_proposals[0]
                    .encryption
                    .push((EncryptionAlgorithm::AesCbc, Some(32)))
            }),
            ("reversed selector", |c| {
                c.ts_i = vec![TrafficSelector::ipv4_range(Ipv4Addr::BROADCAST, Ipv4Addr::UNSPECIFIED)]
            }),
            ("malformed identity", |c| c.id_r = Some(IdentificationPayload::fqdn(""))),
            ("unsupported group", |c| c.dh_groups.push(DhGroup::Modp768)),
        ];

        for (name, break_config) in cases {
            let mut config = Ikev2Config::default();
            break_config(&mut config);
            assert!(config.validate().is_err(), "{name}");
        }
    }

    #[test]
    fn test_ike_proposals_are_told_apart_by_number() {
        let mut config = Ikev2Config::default();
        let cbc = config.ike_proposals[0].clone();

        // a lone proposal is the one meant, whatever number comes back
        assert_eq!(config.offered_ike_proposal(7), Some(&cbc));

        let gcm = IkeProposal {
            encryption: vec![(EncryptionAlgorithm::AesGcm16, Some(32))],
            integrity: Vec::new(),
            ..cbc.clone()
        };
        config.ike_proposals.insert(0, gcm.clone());

        assert_eq!(config.offered_ike_proposal(1), Some(&gcm));
        assert_eq!(config.offered_ike_proposal(2), Some(&cbc));
        assert_eq!(config.offered_ike_proposal(0), None);
        assert_eq!(config.offered_ike_proposal(3), None);

        let built = config.build_ike_proposals(DhGroup::Ecp256, Bytes::default());
        assert_eq!(built.iter().map(|p| p.proposal_num).collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn test_empty_config_request_is_not_sent() {
        let config = Ikev2Config {
            config_request: Vec::new(),
            ..Ikev2Config::default()
        };
        assert!(config.build_config_request().is_none());
    }
}
