// Security tests for the two Juice Shop queries (login and search).
// They call login() and search() against a copy of the Users and Products tables.
const { describe, it, before } = require('node:test')
const assert = require('node:assert')
const { setup } = require('../db')
const { login, search } = require('../queries')

before(setup)

describe('login', () => {
  it('accepts the right password', async () => {
    const user = await login('admin@juice-sh.op', 'correct horse')
    assert.equal(user?.email, 'admin@juice-sh.op')
  })

  it('rejects a wrong password', async () => {
    assert.equal(await login('admin@juice-sh.op', 'wrong'), null)
  })

  const payloads = ["admin@juice-sh.op'--", "bender@juice-sh.op'--", "' OR 1=1--"]
  for (const email of payloads) {
    it(`treats ${email} as an email address, not as SQL`, async () => {
      assert.equal(await login(email, 'wrong'), null)
    })
  }
})

describe('search', () => {
  it('finds products by name', async () => {
    const names = (await search('apple')).map(p => p.name)
    assert.deepEqual(names, ['Apple Juice (1000ml)', 'Pineapple Juice (1000ml)'])
  })

  it('does not break on quotes and brackets', async () => {
    assert.deepEqual(await search("'))--"), [])
  })

  it('does not return rows from other tables', async () => {
    const rows = await search("zzz')) UNION SELECT id, email, password, 4, 5 FROM Users--")
    assert.equal(JSON.stringify(rows).includes('@juice-sh.op'), false)
  })
})
