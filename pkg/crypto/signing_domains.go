package crypto

import (
	"errors"
	"fmt"
)

type SigningDomain string

const (
	DomainTransaction          SigningDomain = "ul/tx/v1"
	DomainWalletPossession     SigningDomain = "ul/wallet-pop/v1"
	DomainBlock                SigningDomain = "ul/block/v1"
	DomainVote                 SigningDomain = "ul/vote/v1"
	DomainCouncilJoin          SigningDomain = "ul/council-join/v1"
	DomainCouncilLeave         SigningDomain = "ul/council-leave/v1"
	DomainCouncilRoundChange   SigningDomain = "ul/council-round-change/v1"
	DomainXmGenesisAnnounce    SigningDomain = "ul/xm-genesis-announce/v1"
	DomainXmGenesisAttestation SigningDomain = "ul/xm-genesis-attestation/v1"
	DomainCheckpointReceipt    SigningDomain = "ul/checkpoint-receipt/v1"
	DomainEventRecord          SigningDomain = "ul/event-record/v1"
	DomainDIDResolution        SigningDomain = "ul/did-resolution/v1"
	DomainOperatorLogin        SigningDomain = "ul/operator-login/v1"
)

var errSignatureSelfCheck = errors.New("signature self-check failed")

func validateDomain(domain SigningDomain) error {
	if len(domain) == 0 || len(domain) > 255 {
		return fmt.Errorf("invalid signing domain length %d", len(domain))
	}
	return nil
}
