// Offline x402 v2 codec check and WWAA-side evidence requirement, synthetic only.
// This program has no wallet, key, signatures, payment authority or rail client.
import assert from 'node:assert/strict'
import {isDeepStrictEqual} from 'node:util'
import {
  encodePaymentRequiredHeader, decodePaymentRequiredHeader,
  encodePaymentSignatureHeader, decodePaymentSignatureHeader,
  encodePaymentResponseHeader, decodePaymentResponseHeader
} from '@x402/core/http'
import {PaymentRequiredV2Schema, PaymentPayloadV2Schema} from '@x402/core/schemas'

const resource = {url: 'https://fixture.invalid/inspection'}
const terms = {
  scheme: 'exact', network: 'mock:local', amount: '25',
  asset: 'TEST', payTo: 'demo-provider', maxTimeoutSeconds: 60
}
const required = {x402Version: 2, resource, accepts: [terms]}
const signature = {
  x402Version: 2, resource, accepted: terms, payload: {signature: 'synthetic-only'}
}
const verify = {isValid: true, payer: 'demo-buyer'} // No real verifier.
const response = {
  success: true, payer: verify.payer, transaction: 'mock-tx-1',
  network: terms.network, amount: terms.amount
}
const headers = new Headers({
  'PAYMENT-REQUIRED': encodePaymentRequiredHeader(required),
  'PAYMENT-SIGNATURE': encodePaymentSignatureHeader(signature),
  'PAYMENT-RESPONSE': encodePaymentResponseHeader(response)
})
const offer = decodePaymentRequiredHeader(headers.get('PAYMENT-REQUIRED'))
const request = decodePaymentSignatureHeader(headers.get('PAYMENT-SIGNATURE'))
const reply = decodePaymentResponseHeader(headers.get('PAYMENT-RESPONSE'))
assert.deepEqual(offer, required)
assert.deepEqual(request, signature)
assert.deepEqual(reply, response)
PaymentRequiredV2Schema.parse(offer)
PaymentPayloadV2Schema.parse(request)
assert.equal(PaymentRequiredV2Schema.safeParse({...offer, accepts: []}).success, false)
assert.equal(PaymentPayloadV2Schema.safeParse({...request, x402Version: 1}).success, false)
assert.throws(() => decodePaymentResponseHeader('%%'))

// This is our fixture policy, not a feature of @x402/core. The agreement and
// the independent observation are separate inputs, never read from a header.
// This model assumes the source and coverage of those inputs are trusted.
// Header decoding checks neither scheme-specific signatures nor finality.
const agreement = {operation: 'original', intent: 'fixture-terms-r1', owner: 'ledger-A'}
const ledger = {
  ...agreement, payer: 'demo-buyer', payTo: 'demo-provider', asset: 'TEST',
  transaction: 'mock-tx-1', network: 'mock:local', amount: '25', final: true
}
function inspect(checked, reply, observation) {
  if (checked?.isValid !== true || !isDeepStrictEqual(offer.accepts, [terms])
      || !isDeepStrictEqual(request.accepted, terms)
      || !isDeepStrictEqual(request.resource, resource)
      || !isDeepStrictEqual(offer.resource, resource)
      || reply?.success !== true || reply.payer !== checked.payer
      || !reply.transaction || reply.network !== terms.network
      || reply.amount !== terms.amount) return 'UNRESOLVED'
  const expected = {
    ...agreement, payer: checked.payer, payTo: terms.payTo, asset: terms.asset,
    transaction: reply.transaction, network: reply.network, amount: reply.amount, final: true
  }
  return isDeepStrictEqual(observation, expected) ? 'MATCHED_FIXTURE' : 'UNRESOLVED'
}
assert.equal(inspect(verify, null, null), 'UNRESOLVED')
assert.equal(inspect(verify, reply, null), 'UNRESOLVED')
assert.equal(inspect(verify, {...reply, success: false}, ledger), 'UNRESOLVED')
const mutations = {
  operation: 'other-op', intent: 'other-terms', owner: 'other-ledger',
  payer: 'other-buyer', payTo: 'other-provider', asset: 'OTHER',
  transaction: 'other-tx', network: 'mock:other', amount: '24', final: false
}
for (const [k, v] of Object.entries(mutations)) {
  assert.equal(inspect(verify, reply, {...ledger, [k]: v}), 'UNRESOLVED', k)
}
assert.equal(inspect(verify, reply, ledger), 'MATCHED_FIXTURE')
console.log(JSON.stringify({
  roundTrips: [...headers.keys()], v2StructuralSchemas: 2, rejectedFormatControls: 3,
  unresolvedControls: 3 + Object.keys(mutations).length,
  positiveControl: inspect(verify, reply, ledger), synthetic: true
}))
