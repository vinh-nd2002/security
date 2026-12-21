// Regression test for the NoSQL login bypass in nodejs-goof (read it; you do not run it).
//
// It mounts the real loginHandler from routes/index.js and replaces User.find with a
// small in-memory stand-in for MongoDB that understands the operators an attacker sends.
// Each test posts a JSON body to /login and checks the status code.
const request = require('supertest')

function buildApp () {
  const express = require('express')
  const bodyParser = require('body-parser')
  const session = require('express-session')
  const mongoose = require('mongoose')

  // Register the models that routes/index.js expects, without connecting to MongoDB.
  if (!mongoose.modelNames().includes('User')) {
    mongoose.model('Todo', new mongoose.Schema({ content: Buffer, updated_at: Date }))
    mongoose.model('User', new mongoose.Schema({ username: String, password: String }))
  }

  // Stand-in for MongoDB: one user, and the query operators an attacker sends.
  const users = [{ username: 'admin@snyk.io', password: 'SuperSecretPassword' }]
  const isOperatorObject = (v) => v !== null && typeof v === 'object' &&
    Object.keys(v).length > 0 && Object.keys(v).every(k => k.startsWith('$'))
  const matches = (value, cond) => {
    if (!isOperatorObject(cond)) return JSON.stringify(value) === JSON.stringify(cond)
    return Object.entries(cond).every(([op, arg]) => {
      if (op === '$eq') return value === arg
      if (op === '$ne') return value !== arg
      if (op === '$gt') return value > arg
      if (op === '$regex') return new RegExp(arg).test(value)
      throw new Error('Operator not supported by the test stand-in: ' + op)
    })
  }
  mongoose.model('User').find = (filter, callback) => {
    const found = users.filter(u => Object.entries(filter).every(([k, v]) => matches(u[k], v)))
    process.nextTick(() => callback(null, found))
  }

  const routes = require('../routes')
  const app = express()
  app.use(session({ secret: 'test only', resave: false, saveUninitialized: false }))
  app.use(bodyParser.json())
  app.use(bodyParser.urlencoded({ extended: false }))
  app.post('/login', routes.loginHandler)
  return app
}

const target = process.env.GOOF_URL || buildApp()

describe('POST /login', function () {
  this.timeout(10000)

  it('logs in with the right password', () =>
    request(target).post('/login')
      .send({ username: 'admin@snyk.io', password: 'SuperSecretPassword' })
      .expect(302)
      .expect('Location', '/admin'))

  it('rejects a wrong password', () =>
    request(target).post('/login')
      .send({ username: 'admin@snyk.io', password: 'wrong' })
      .expect(401))

  const payloads = [{ $gt: '' }, { $ne: 'x' }, { $regex: '.*' }]
  for (const password of payloads) {
    it(`rejects ${JSON.stringify(password)} as a password`, () =>
      request(target).post('/login')
        .send({ username: 'admin@snyk.io', password })
        .expect(401))
  }
})
