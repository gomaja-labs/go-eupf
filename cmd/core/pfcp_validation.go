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

// TS 29.244 V20.2.0 §7.2.3.2 restricts rejected responses to Cause and
// the specified exceptions, removing Recovery Time Stamp on rejected Setup
// even though Table 7.4.4.2-1 marks it mandatory for Setup Responses.
func (conn *PfcpConnection) errorResponse(responseType uint8, seid uint64, seq uint32, cause uint8, offending *ie.IE) message.Message {
	switch responseType {
	case message.MsgTypeAssociationSetupResponse:
		return message.NewAssociationSetupResponse(seq, conn.profile.NodeID(conn.nodeId), ie.NewCause(cause), offending)
	case message.MsgTypeAssociationUpdateResponse:
		return message.NewAssociationUpdateResponse(seq, conn.profile.NodeID(conn.nodeId), ie.NewCause(cause), offending)
	case message.MsgTypeAssociationReleaseResponse:
		return message.NewAssociationReleaseResponse(seq, conn.profile.NodeID(conn.nodeId), ie.NewCause(cause), offending)
	case message.MsgTypeSessionEstablishmentResponse:
		return conn.rejectEstablishment(seid, seq, cause, offending)
	case message.MsgTypeSessionModificationResponse:
		return message.NewSessionModificationResponse(seid, seq, ie.NewCause(cause), offending)
	case message.MsgTypeSessionDeletionResponse:
		return message.NewSessionDeletionResponse(seid, seq, ie.NewCause(cause), offending)
	}
	return nil
}

// TS 29.244 V20.2.0 §§7.2.2.4.2, 7.6.3 and 7.6.7. Only Modification
// and Deletion can identify a local session by the request header.
// An unparseable Establishment has no decoded CP F-SEID.
func (conn *PfcpConnection) framingErrorResponse(h *message.Header, offending *ie.IE) message.Message {
	conn.stateMu.RLock()
	defer conn.stateMu.RUnlock()
	var seid uint64
	if h.Type == message.MsgTypeSessionModificationRequest || h.Type == message.MsgTypeSessionDeletionRequest {
		if assoc := conn.sessionAssociation(h.SEID); assoc != nil {
			seid = assoc.Sessions[h.SEID].RemoteSEID
		}
	}
	return conn.errorResponse(h.Type+1, seid, h.Sequence(), ie.CauseInvalidLength, offending)
}
