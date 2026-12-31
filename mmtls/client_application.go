package mmtls

import (
	"errors"
	"fmt"
	"math"
)

// sealApplication encrypts one long-link frame into one application record.
// The outgoing sequence advances only after the record has been sealed.
func (m *MMTLS) sealApplication(command, sequence uint32, payload []byte) ([]byte, error) {
	if m.appKey == nil || (m.state != stateClientFinished && m.state != stateEstablished) {
		return nil, errors.New("mmtls: application keys are not established")
	}
	envelope, err := PackLonglink(command, sequence, payload)
	if err != nil {
		return nil, err
	}
	if m.clientSeq == math.MaxUint64 {
		return nil, errors.New("mmtls: client sequence exhausted")
	}
	wire, err := sealRecord(magicRecord, envelope, m.appKey.clientKey, m.appKey.clientNonce, m.clientSeq)
	if err != nil {
		return nil, err
	}
	m.clientSeq++
	return wire, nil
}

// sealFragmentedApplication encodes one long-link frame across as many
// consecutive application records as needed. The whole counter range is
// reserved before any record is returned, so a failure never consumes a
// sequence number.
func (m *MMTLS) sealFragmentedApplication(command, sequence uint32, payload []byte) ([]byte, error) {
	if m.appKey == nil || (m.state != stateClientFinished && m.state != stateEstablished) {
		return nil, errors.New("mmtls: application keys are not established")
	}
	if len(payload) > maxFragmentedPayload {
		return nil, fmt.Errorf("mmtls: fragmented payload too large: %d > %d", len(payload), maxFragmentedPayload)
	}
	envelope, err := longlinkEnvelope(command, sequence, payload)
	if err != nil {
		return nil, err
	}
	count := (len(envelope) + maxRecordPlaintext - 1) / maxRecordPlaintext
	if uint64(count) > math.MaxUint64-m.clientSeq {
		return nil, errors.New("mmtls: client sequence exhausted")
	}
	wire := make([]byte, 0, len(envelope)+21*count)
	next := m.clientSeq
	for offset := 0; offset < len(envelope); offset += maxRecordPlaintext {
		end := offset + maxRecordPlaintext
		if end > len(envelope) {
			end = len(envelope)
		}
		rec, err := sealRecord(magicRecord, envelope[offset:end], m.appKey.clientKey, m.appKey.clientNonce, next)
		if err != nil {
			return nil, err
		}
		wire = append(wire, rec...)
		next++
	}
	m.clientSeq = next
	return wire, nil
}
