package core

import (
	"errors"
	"fmt"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

type requestIEError struct {
	cause     uint8
	offending ie.IEType
	err       error
}

func (e *requestIEError) Error() string { return fmt.Sprintf("PFCP IE %d: %v", e.offending, e.err) }
func (e *requestIEError) Unwrap() error { return e.err }

func invalidRequestIE(typ ie.IEType, err error) *requestIEError {
	cause := ie.CauseMandatoryIEIncorrect
	// TS 29.244 V20.2.0 clauses 7.6.7 and 7.6.8 distinguish framing from invalid values.
	var decode *ie.DecodeError
	if errors.As(err, &decode) {
		if errors.Is(err, ie.ErrInvalidLength) {
			cause = ie.CauseInvalidLength
		}
		if !decode.TypeUnknown {
			typ = decode.Type
		}
	}
	return &requestIEError{cause, typ, err}
}

// TS 29.244 V20.2.0 §§8.2.37 and 7.6.8: a present CP F-SEID must
// advertise at least one address, including when changing a session.
func parseCPFSEID(value *ie.IE) (*ie.FSEIDFields, *requestIEError) {
	if value == nil {
		return nil, &requestIEError{ie.CauseMandatoryIEMissing, ie.FSEID, ie.ErrIENotFound}
	}
	fields, err := value.FSEID()
	if err != nil {
		return nil, invalidRequestIE(ie.FSEID, err)
	}
	if !fields.HasIPv4() && !fields.HasIPv6() {
		return nil, invalidRequestIE(ie.FSEID, errors.New("CP F-SEID has no address"))
	}
	return fields, nil
}

type requiredIE struct {
	typ   ie.IEType
	value *ie.IE
}

func requireIEs(fields ...requiredIE) *requestIEError {
	for _, field := range fields {
		// TS 29.244 V20.2.0 clause 7.6.6: presence is distinct from a malformed value.
		if field.value == nil {
			return &requestIEError{ie.CauseMandatoryIEMissing, field.typ, ie.ErrIENotFound}
		}
		var err error
		switch field.typ {
		case ie.NodeID:
			_, err = field.value.NodeID()
		case ie.RecoveryTimeStamp:
			_, err = field.value.RecoveryTimeStamp()
		}
		if err != nil {
			return invalidRequestIE(field.typ, err)
		}
	}
	return nil
}

// errorResponse includes the mandatory response fields even when rejecting a request.
// TS 29.244 V20.2.0 clause 7.2.3.2, Tables 7.4.4.2/4/6-1 and clauses 7.5.3/5/7.
func (conn *PfcpConnection) errorResponse(responseType uint8, seid uint64, seq uint32, cause uint8, offending *ie.IE) message.Message {
	node := conn.profile.NodeID(conn.nodeId)
	switch responseType {
	case message.MsgTypeAssociationSetupResponse:
		return message.NewAssociationSetupResponse(seq, node, ie.NewCause(cause), ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp), offending)
	case message.MsgTypeAssociationUpdateResponse:
		return message.NewAssociationUpdateResponse(seq, node, ie.NewCause(cause), offending)
	case message.MsgTypeAssociationReleaseResponse:
		return message.NewAssociationReleaseResponse(seq, node, ie.NewCause(cause), offending)
	case message.MsgTypeSessionEstablishmentResponse:
		return message.NewSessionEstablishmentResponse(seid, seq, node, ie.NewCause(cause), offending)
	case message.MsgTypeSessionModificationResponse:
		return message.NewSessionModificationResponse(seid, seq, ie.NewCause(cause), offending)
	case message.MsgTypeSessionDeletionResponse:
		return message.NewSessionDeletionResponse(seid, seq, ie.NewCause(cause), offending)
	}
	return nil
}

func (conn *PfcpConnection) peerSessionSEID(localSEID uint64, addr string) uint64 {
	if association := conn.GetAssociation(addr); association != nil {
		if session := association.Sessions[localSEID]; session != nil {
			return session.RemoteSEID
		}
	}
	return 0
}
