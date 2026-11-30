// Entry point for the extension code the interop test needs; esbuild bundles it for run.mjs.
export { DkgCoordinatorSession } from '@/core/multisig/dkg-coordinator'
export { createEnvelopeFactory, parseEnvelope, deviceId } from '@/core/multisig/messages'
export {
  parseRosterLockPayload,
  parseDkgEnvelopePayload,
  parseRound1EchoPayload,
  parseKeysetSetupPayload,
  parseDkgFinalPayload,
  round1Hash
} from '@/core/multisig/dkg-protocol'
export { createEnvelopeUREncoder, decodeEnvelopeUR, MULTISIG_UR_TYPE } from '@/lib/multisig-ur'
export { URDecoder } from '@ngraveio/bc-ur'
export { signEnvelope, verifyEnvelope, canonicalEnvelopeBytes, envelopePayloadHash } from '@/core/multisig/envelope-signing'
export { buildRoster, rosterHash } from '@/core/multisig/roster'
