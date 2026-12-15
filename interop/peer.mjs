// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

// Independent test peer. Only Node built-ins, no Go grant or token code.
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const issuer = 'https://build.example'
const audience = 'https://partner.example'
const makeKey = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
const current = makeKey(),
  next = makeKey()
const now = () => Math.floor(Date.now() / 1000)
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const decode = value => JSON.parse(Buffer.from(value, 'base64url'))
const options = key => ({ key, dsaEncoding: 'ieee-p1363' })

function sample(workload, sub, rotated = false, retire_after = false) {
  const iat = now()
  const body = {
    iss: issuer,
    aud: audience,
    sub,
    iat,
    exp: iat + 60,
    jti: randomUUID(),
    scope: 'tickets:read',
  }
  const input = `${encode({ typ: 'oauth-wag+jwt', alg: 'ES256' })}.${encode(body)}`
  const signature = sign(
    'sha256',
    Buffer.from(input),
    options((rotated ? next : current).privateKey),
  )
  return {
    workload,
    rotated,
    retire_after,
    assertion: `${input}.${signature.toString('base64url')}`,
  }
}

async function run(args, input, expected, exit = 0) {
  const cli = spawn('./wag', [...args, '-json'], { stdio: ['pipe', 'pipe', 'inherit'] })
  let output = ''
  cli.stdout.setEncoding('utf8').on('data', chunk => {
    output += chunk
  })
  cli.stdin.end(input)
  const [code] = await once(cli, 'close')
  assert.equal(code, exit)
  const report = JSON.parse(output)
  assert.equal(report.plan, 'wag-02/es256-v1')
  const statuses = Object.fromEntries(report.results.map(r => [r.id, r.status]))
  for (const [id, status] of Object.entries(expected)) assert.equal(statuses[id], status, id)
  console.log(args[0], expected)
}

const dir = mkdtempSync(join(tmpdir(), 'wag-public-'))
try {
  const files = [current, next].map(({ publicKey }, i) => {
    const path = join(dir, `${i}.pem`)
    writeFileSync(path, publicKey.export({ format: 'pem', type: 'spki' }))
    return path
  })
  const publication = join(dir, 'publication.json')
  const keys = [current, next].map(pair => pair.publicKey.export({ format: 'jwk' }))
  const snapshot = { issuer, jwks_uri: `${issuer}/keys`, jwks: { keys } }
  writeFileSync(publication, JSON.stringify(snapshot))
  const args = [
    'issuer',
    '-key',
    files[0],
    '-next-key',
    files[1],
    '-issuer',
    issuer,
    '-audience',
    audience,
    '-publication',
    publication,
  ]
  const series = [sample('first', 'Build/7'), sample('first', 'Build/7', true, true)]
  await run(args, JSON.stringify([...series, sample('second', 'build/7', true)]), {
    'ISS-03': 'PASS',
    'ISS-04': 'PASS',
    'ISS-08': 'PASS',
    'ISS-09': 'PASS',
    'ISS-10': 'PASS',
  })
  keys.pop()
  writeFileSync(publication, JSON.stringify(snapshot))
  await run(args, JSON.stringify(series), {
    'ISS-08': 'WARNING',
    'ISS-10': 'PASS',
    'ISS-04': 'NOT_TESTED',
  })
  await run(
    args,
    JSON.stringify([...series, sample('second', 'Build/7', true)]),
    { 'ISS-03': 'FAIL', 'ISS-04': 'FAIL' },
    1,
  )
} finally {
  rmSync(dir, { recursive: true })
}

// The test AS intentionally permits reuse. Draft-02 leaves this open.
const server = createServer(async (req, res) => {
  const reply = (status, body) =>
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  if (req.url === '/.well-known/oauth-authorization-server') {
    return reply(200, {
      issuer: audience,
      grant_types_supported: ['urn:ietf:params:oauth:grant-type:jwt-bearer'],
      authorization_grant_profiles_supported: ['urn:ietf:params:oauth:grant-profile:wag'],
    })
  }
  if (req.method !== 'POST' || req.url !== '/token') return reply(404, {})
  let body = ''
  for await (const chunk of req) body += chunk
  const form = new URLSearchParams(body)
  if (
    form.get('grant_type') !== 'urn:ietf:params:oauth:grant-type:jwt-bearer' ||
    form.has('client_id') ||
    req.headers.authorization
  )
    return reply(400, { error: 'invalid_request' })
  const [header, payload, signature] = form.get('assertion').split('.')
  if (
    !verify(
      'sha256',
      Buffer.from(`${header}.${payload}`),
      options(current.publicKey),
      Buffer.from(signature, 'base64url'),
    )
  )
    return reply(400, { error: 'invalid_grant' })
  const claims = decode(payload)
  if (
    decode(header).typ !== 'oauth-wag+jwt' ||
    claims.iss !== issuer ||
    claims.aud !== audience ||
    !claims.sub ||
    !claims.jti ||
    claims.exp <= now()
  )
    return reply(400, { error: 'invalid_grant' })
  if (form.get('resource') !== 'https://tickets.example')
    return reply(400, {
      error: 'invalid_target',
      error_description: 'Administrator: check allowed resource',
    })
  if (
    ![claims.scope, form.get('scope') ?? claims.scope].every(s =>
      s.split(' ').includes('tickets:read'),
    )
  )
    return reply(400, { error: 'invalid_scope' })
  reply(200, {
    access_token: randomUUID(),
    token_type: 'Bearer',
    scope: 'tickets:read',
    expires_in: claims.exp - now(),
  })
})
server.listen(0, '127.0.0.1')
await once(server, 'listening')
try {
  const args = [
    'server',
    '-origin',
    `http://127.0.0.1:${server.address().port}`,
    '-signing-key',
    '-',
  ]
  const key = current.privateKey.export({ format: 'pem', type: 'pkcs8' })
  const expected = {
    'META-02': 'PASS',
    'AS-02': 'PASS',
    'AS-04': 'PASS',
    'AS-06': 'PROFILE_MISMATCH',
    'AS-20': 'WARNING',
    'RS-01': 'NOT_TESTED',
  }
  await run(args, key, expected)
  await run([...args, '-strict'], key, expected, 1)
} finally {
  server.close()
}
