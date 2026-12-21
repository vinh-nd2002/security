// Network check for the DocShare support team: ping a host and show the result.
const express = require('express')
const { exec } = require('node:child_process')

const app = express()

app.get('/api/ping', (req, res) => {
  const host = req.query.host
  exec('ping -c 1 ' + host, { timeout: 5000 }, (err, stdout, stderr) => {
    res.type('text/plain').send(stdout + stderr)
  })
})

module.exports = app
