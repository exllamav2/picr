// Functional probes for note 020. Locked package internals, no network or keys.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = fileURLToPath(new URL('../../', import.meta.url))
const modules = resolve(process.argv[2] ?? resolve(root, 'impl/picr-libp2p-js/node_modules'))
const json = path => JSON.parse(readFileSync(path, 'utf8'))
for (const [name, version] of [['@libp2p/noise', '17.0.13'], ['libp2p', '3.5.6']]) {
  assert.equal(json(resolve(modules, name, 'package.json')).version, version)
}
const load = path => import(pathToFileURL(resolve(modules, path)).href)
const { getSignaturePayload } = await load('@libp2p/noise/dist/src/utils.js')
const { NoiseHandshakePayload } = await load('@libp2p/noise/dist/src/proto/payload.js')
const { Upgrader } = await load('libp2p/dist/src/upgrader.js')

const sample = Uint8Array.from({ length: 32 }, (_, i) => i)
const expected = Buffer.concat([Buffer.from('noise-libp2p-static-key:', 'utf8'), sample])
assert.deepEqual(Buffer.from(getSignaturePayload(sample)), expected)
console.log('JS signature input matches prefix and sample bytes, length', expected.length)

const cases = json(resolve(root, 'tests/vectors/bp_t_noise.json')).decode
function extensions (name) {
  const row = cases.find(item => item.name === name)
  return NoiseHandshakePayload.decode(Buffer.from(row.payload_hex, 'hex')).extensions
}
const absent = extensions('absent_empty_extensions')
for (const name of ['t1_message3_initiator', 'malformed_no_suites',
  'malformed_duplicate_picr_offer_in_one_extensions',
  'malformed_duplicate_picr_offer_across_extensions']) {
  assert.deepEqual(extensions(name), absent)
}
assert.deepEqual(extensions('unknown_extension_sibling_fields').streamMuxers, ['y'])
console.log('Stock decoder keeps the muxer and loses field 1561 in four carrier cases')

// Feed a synthetic successful encrypter result into the real upgrade step.
// Test the boundary on both sides, without constructing a live connection.
for (const direction of ['inbound', 'outbound']) {
  const upgrader = new Upgrader({ connectionGater: {} }, {
    connectionEncrypters: [], streamMuxers: []
  })
  const log = Object.assign(() => {}, { newScope: () => log, trace: () => {}, error: () => {} })
  const raw = { log, remoteAddr: { getComponents: () => [] } }
  const secured = { remotePeer: { equals: () => false }, connection: {}, protocol: '/noise' }
  let reads = 0
  const encrypted = {
    ...secured,
    get remoteExtensions () { reads++; return { marker: true } }
  }
  const method = direction === 'inbound' ? '_encryptInbound' : '_encryptOutbound'
  upgrader[method] = async () => encrypted
  upgrader._createConnection = options => ({ ...options, log })
  const result = await upgrader._performUpgrade(raw, direction, {})
  assert.equal(result.remotePeer, secured.remotePeer)
  assert.equal(result.stream, secured.connection)
  assert.equal(result.cryptoProtocol, secured.protocol)
  assert.equal(reads, 0)
  assert.equal('remoteExtensions' in result, false)
  console.log(direction, 'upgrade passes peer, stream and protocol, drops remoteExtensions')
}
