import { describe, before, after, it } from 'node:test'
import { execFile } from 'node:child_process'
import assert from 'node:assert'
import querystring from 'node:querystring'
import crypto from 'node:crypto'
import path from 'node:path'
import fs from 'node:fs'
import { promisify } from 'node:util'
import supertest from 'supertest'
import nock from 'nock'
import { actorIdOf } from 'activitypub-webfinger'
import {
  nockSetup,
  nockFormat,
  addFollower,
  addToCollection,
  removeFromCollection,
  override,
  registerContext,
  allowAll,
  denyAll,
  allow,
  mapActor,
  resetAccess,
  makeActor,
  makeObject,
  nockSignature,
  nockSignatureFragment,
  nockKeyRotate,
  setActorStatus,
  clearActorStatus,
  getBody,
  getRequestHeaders,
  postInbox,
  resetBodies,
  resetRequestHeaders,
  resetInbox
} from '@evanp/activitypub-nock'
import { makeApp } from './index.js'
import net from 'node:net'
import { tmpdir } from 'node:os'

process.env.NODE_TLS_REJECT_UNAUTHORIZED = 0

const BAD_PORT = 63546 // Cu

const CLIENT_SELECTOR = { username: 'client', type: 'Application', num: 1, domain: 'client.example' }
const CLIENT_ID = nockFormat(CLIENT_SELECTOR)
const REDIRECT_URI = 'https://client.example/oauth/callback'
const AS2 =
  'application/ld+json; profile="https://www.w3.org/ns/activitystreams"'
const AS2_CONTEXT = 'https://www.w3.org/ns/activitystreams'
const AS2_MEDIA_TYPE = 'application/activity+json; charset=utf-8'
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public'

const SOFTWARE_ID = 'F3457B50-719D-45FE-8B8E-C64FE7E6B4E8'
const SOFTWARE_VERSION = '1.2.3'

const delay = (t) => new Promise((resolve) => setTimeout(resolve, t))

const makeSupertestFetch = (client, origin) => async (input, init) => {
  const req = new Request(input, init)
  const url = new URL(req.url)
  assert.strictEqual(url.origin, origin)
  assert.strictEqual(req.method, 'GET')
  const res = await client.get(url.pathname + url.search)
    .set(Object.fromEntries(req.headers))
    .set('Host', url.host)
    .redirects(0)
  return new Response(res.text, {
    status: res.status,
    headers: res.headers
  })
}

const defaultClient = {
  '@context': [AS2_CONTEXT, 'https://purl.archive.org/socialweb/oauth'],
  type: 'Application',
  id: CLIENT_ID,
  redirectURI: REDIRECT_URI,
  nameMap: {
    en: 'Test scripts for onepage.pub'
  }
}

const idOf = (object) => typeof object === 'string' ? object : object.id

const base64URLEncode = (str) =>
  str
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '')

function parseTiming (header) {
  const timing = {}
  for (const metric of header.split(/,\s*/)) {
    const parts = metric.split(';')
    const name = parts.shift()
    timing[name] = {}
    for (const part of parts) {
      const [key, value] = part.split('=', 2)
      timing[name][key] = value
    }
  }
  return timing
}

function parseAuthenticateHeader (header) {
  return header.split(/,\s*(?=\w+=")/).reduce((acc, part, i) => {
    if (i === 0 && part.indexOf(' ') !== -1) {
      const [scheme, rest] = part.split(/\s+/, 2)
      acc.scheme = scheme
      part = rest
    }
    const m = /(\w+)="([^"]*)"/.exec(part)
    if (m) acc[m[1]] = m[2]
    return acc
  }, {})
}

// Start tests

const LOCAL_ORIGIN = 'https://local.example'
const LOCAL_HOST = new URL(LOCAL_ORIGIN).host

const makeLocalApp = async (props = {}) => {
  const uploadDir = await fs.promises.mkdtemp(path.join(tmpdir(), 'onepage-pub-local-'))
  let app
  try {
    app = await makeApp({
      OPP_DATABASE: ':memory:',
      OPP_ORIGIN: LOCAL_ORIGIN,
      OPP_LOG_LEVEL: 'silent',
      OPP_UPLOAD_DIR: uploadDir,
      ...props
    })
  } catch (err) {
    await fs.promises.rm(uploadDir, { recursive: true, force: true })
    throw err
  }
  return {
    app,
    request: supertest(app),
    close: async () => {
      try {
        await app.close()
      } finally {
        await fs.promises.rm(uploadDir, { recursive: true, force: true })
      }
    }
  }
}

describe('onepage.pub', () => {
  let fixture
  let request

  const localPath = (id) => {
    const url = new URL(id, LOCAL_ORIGIN)
    assert.strictEqual(url.origin, LOCAL_ORIGIN)
    return url.pathname + url.search
  }

  before(async () => {
    fixture = await makeLocalApp()
    request = fixture.request
  })

  after(async () => {
    if (fixture) {
      await settle()
      await fixture.close()
    }
  })

  const registerUser = (() => {
    let i = 100
    return async () => {
      i++
      const username = `testuser${i}`
      const password = `testpassword${i}`
      const reg = await request.post('/register')
        .type('form')
        .send({ username, password, confirmation: password })
        .expect(200)
      const token = reg.text.match(/<span class="token">(.*?)<\/span>/)[1]
      const cookie = (reg.headers['set-cookie'] || [])
        .map(value => value.split(';')[0])
        .join('; ')
      return [username, token, password, cookie]
    }
  })()

  const userToActor = async (username) => {
    const actorId = await actorIdOf(`${username}@${LOCAL_HOST}`, {
      fetch: makeSupertestFetch(request, LOCAL_ORIGIN)
    })
    assert.strictEqual(typeof actorId, 'string', `Could not discover actor for ${username}`)
    const actorRes = await request.get(localPath(actorId))
      .set('Accept', AS2)
      .expect(200)
    return actorRes.body
  }

  const registerActor = async () => {
    const [username, token, , cookie] = await registerUser()
    const actor = await userToActor(username)
    return [actor, token, cookie]
  }

  const doActivity = async (actor, token, activity) => {
    const res = await request.post(localPath(actor.outbox))
      .set('Content-Type', AS2)
      .set('Authorization', `Bearer ${token}`)
      .send(activity)
    if (res.status !== 201) {
      throw new Error(`Bad status code ${res.status}: ${res.text}`)
    }
    return res.body
  }

  const failActivity = async (actor, token, activity) => {
    const res = await request.post(localPath(actor.outbox))
      .set('Content-Type', AS2)
      .set('Authorization', `Bearer ${token}`)
      .send(activity)
    if (res.status >= 200 && res.status <= 299) {
      throw new Error(
        `Good status code ${res.status} for activity that should fail: ${res.text}`
      )
    }
    return res.status
  }

  const getObject = async (id, token = null) => {
    const headers = {
      Accept:
        'application/ld+json; profile="https://www.w3.org/ns/activitystreams",application/activity+json,application/json'
    }
    if (token) {
      headers.Authorization = `Bearer ${token}`
    }
    const res = await request.get(localPath(id))
      .set(headers)
    if (res.status !== 200) {
      throw new Error(`Bad status code ${res.status}`)
    }
    return res.body
  }

  const getMembers = async (collection, token = null) => {
    const url = typeof collection === 'string' ? collection : collection.id
    if (!url) {
      throw new Error(`Invalid collection ${collection}`)
    }
    const coll = await getObject(url, token)
    if ('orderedItems' in coll) {
      return coll.orderedItems
    } else if ('items' in coll) {
      return coll.items
    } else if ('first' in coll) {
      let members = []
      let pageObj = null
      for (let page = coll.first; page; page = pageObj.next) {
        const pageId = typeof page === 'string' ? page : page.id
        pageObj = await getObject(pageId, token)
        for (const prop of ['orderedItems', 'items']) {
          if (prop in pageObj) {
            members = members.concat(pageObj[prop])
          }
        }
      }
      return members
    } else {
      throw new Error(
        `Invalid collection ${url}: no items, orderedItems, or first`
      )
    }
  }

  const isInStream = async (collection, object, token = null) => {
    const objectId = typeof object === 'string' ? object : object.id
    const members = await getMembers(collection, token)
    return members.some((item) => item.id === objectId)
  }

  const getProxy = async (id, actor, token) => {
    const res = await request.post(localPath(actor.endpoints.proxyUrl))
      .type('form')
      .set('Authorization', `Bearer ${token}`)
      .send({ id })
    if (res.status !== 200) {
      return false
    } else {
      return res.body
    }
  }

  const cantUpdate = async (actor, token, object, properties) => {
    return failActivity(actor, token, {
      type: 'Update',
      object: { ...object, ...properties }
    })
  }

  const settle = async () => {
    let count = null

    do {
      const res = await request.get('/queue')
        .expect(200)
      count = res.body
      if (count > 0) {
        await delay(1)
      }
    } while (count > 0)
  }

  describe('app.models', () => {
    it('exposes a models object', () => {
      assert.ok(fixture.app.models)
      assert.strictEqual(typeof fixture.app.models, 'object')
    })

    for (const name of ['ActivityObject', 'Activity', 'Collection', 'RemoteActivity']) {
      it(`exposes the ${name} constructor`, async () => {
        const Model = fixture.app.models?.[name]
        assert.strictEqual(typeof Model, 'function')
        assert.strictEqual(Model.name, name)
        const id = 'https://objectstorage.example/objects/1'
        const instance = new Model({ id })
        assert.strictEqual(await instance.id(), id)
      })
    }
  })

  describe('ActivityObject', () => {
    for (const [type, expected] of [
      [['Collection', 'ItemList'], true],
      [['ItemList', 'OrderedCollection'], true],
      [['CollectionPage', 'Collection'], true],
      [['Note', 'Article'], false]
    ]) {
      it(`isCollection() returns ${expected} for ${JSON.stringify(type)}`, async () => {
        const { ActivityObject } = fixture.app.models
        const object = new ActivityObject({ type })
        assert.strictEqual(await object.isCollection(), expected)
      })
    }

    for (const [type, expected] of [
      ['CollectionPage', true],
      ['OrderedCollectionPage', true],
      ['Collection', false],
      [['CollectionPage', 'Collection'], true],
      [['ItemList', 'OrderedCollectionPage'], true],
      [['Collection', 'OrderedCollection'], false]
    ]) {
      it(`isCollectionPage() returns ${expected} for ${JSON.stringify(type)}`, async () => {
        const { ActivityObject } = fixture.app.models
        const object = new ActivityObject({ type })
        assert.strictEqual(await object.isCollectionPage(), expected)
      })
    }

    for (const [type, expected] of [
      ['Collection', true],
      ['OrderedCollection', true],
      [['ItemList', 'Collection'], true],
      [['OrderedCollection', 'Collection'], true],
      ['CollectionPage', false],
      ['OrderedCollectionPage', false],
      [['Collection', 'CollectionPage'], false],
      [['CollectionPage', 'Collection'], false],
      [['OrderedCollection', 'OrderedCollectionPage'], false],
      ['Note', false]
    ]) {
      it(`isCollectionRoot() returns ${expected} for ${JSON.stringify(type)}`, async () => {
        const { ActivityObject } = fixture.app.models
        const object = new ActivityObject({ type })
        assert.strictEqual(await object.isCollectionRoot(), expected)
      })
    }

    for (const type of [
      'Key', 'PublicKey', 'CryptographicKey',
      ['Key', 'Object'], ['Object', 'PublicKey'], ['Object', 'CryptographicKey']
    ]) {
      it(`brief() retains key fields for ${JSON.stringify(type)}`, async () => {
        const { ActivityObject } = fixture.app.models
        const owner = 'https://social.example/actors/1'
        const publicKeyPem = 'test public key'
        const object = new ActivityObject({ type, owner, publicKeyPem })
        const brief = await object.brief()
        assert.deepStrictEqual(brief.type, type)
        assert.strictEqual(brief.owner, owner)
        assert.strictEqual(brief.publicKeyPem, publicKeyPem)
      })
    }

    for (const type of ['Note', ['Note', 'Object'], ['Object', 'Note']]) {
      it(`brief() retains content and contentMap for ${JSON.stringify(type)}`, async () => {
        const { ActivityObject } = fixture.app.models
        const content = 'Good morning'
        const contentMap = { fr: 'Bonjour' }
        const object = new ActivityObject({ type, content, contentMap })
        const brief = await object.brief()
        assert.deepStrictEqual(brief.type, type)
        assert.strictEqual(brief.content, content)
        assert.deepStrictEqual(brief.contentMap, contentMap)
      })
    }

    const firstPageId = 'https://social.example/pages/1'
    for (const [type, first] of [
      ['Collection', firstPageId],
      ['OrderedCollection', { type: 'OrderedCollectionPage', id: firstPageId }],
      [['Collection', 'ItemList'], { type: 'CollectionPage', id: firstPageId }],
      [['ItemList', 'OrderedCollection'], firstPageId]
    ]) {
      it(`brief() retains the first page ID for ${JSON.stringify(type)}`, async () => {
        const { ActivityObject } = fixture.app.models
        const object = new ActivityObject({ type, first })
        const brief = await object.brief()
        assert.deepStrictEqual(brief.type, type)
        assert.strictEqual(brief.first, firstPageId)
      })
    }

    it('brief() omits first when the first page is a Link', async () => {
      const { ActivityObject } = fixture.app.models
      const object = new ActivityObject({
        type: 'Collection',
        first: { type: 'Link', href: firstPageId }
      })
      const brief = await object.brief()
      assert.strictEqual(Object.hasOwn(brief, 'first'), false)
    })

    it('brief() omits first when the Link has its own ID', async () => {
      const { ActivityObject } = fixture.app.models
      const object = new ActivityObject({
        type: 'Collection',
        first: { type: 'Link', id: 'https://social.example/links/1', href: firstPageId }
      })
      const brief = await object.brief()
      assert.strictEqual(Object.hasOwn(brief, 'first'), false)
    })

    it('compressed() replaces an embedded actor with its ID', async () => {
      const { ActivityObject } = fixture.app.models
      const id = 'https://social.example/actors/1'
      const object = new ActivityObject({ actor: { id } })
      const compressed = await object.compressed()
      assert.strictEqual(compressed.actor, id)
    })

    it('compressed() handles an undefined to property', async () => {
      const { ActivityObject } = fixture.app.models
      const id = 'https://social.example/actors/1'
      const object = new ActivityObject({ actor: { id }, to: undefined })
      const compressed = await object.compressed()
      assert.strictEqual(compressed.to, undefined)
      assert.strictEqual(compressed.actor, id)
    })

    it('compressed() skips null and undefined entries in a recipient array', async () => {
      const { ActivityObject } = fixture.app.models
      const id = 'https://social.example/actors/1'
      const object = new ActivityObject({ to: [null, PUBLIC, undefined, { id }] })
      const compressed = await object.compressed()
      assert.deepStrictEqual(compressed.to, [PUBLIC, id])
    })

    it('copyAddresseeProps() merges unique recipient IDs and skips Links', async () => {
      const { ActivityObject } = fixture.app.models
      const existing = 'https://social.example/actors/1'
      const added = 'https://social.example/actors/2'
      const href = 'https://social.example/actors/3'
      const object = {
        type: 'Note',
        to: [PUBLIC, existing],
        cc: { type: 'Mention', href }
      }
      const activity = {
        type: 'Create',
        to: [existing, { type: 'Link', href }, { type: 'Person', id: added }],
        cc: { type: 'Link', id: 'https://social.example/links/1', href }
      }

      await ActivityObject.copyAddresseeProps(object, activity)

      assert.deepStrictEqual(object, { type: 'Note', to: [PUBLIC, existing, added] })
    })
  })

  describe('Root object', () => {
    it('can get the root object', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/`))
        .set('Host', LOCAL_HOST)
        .set({
          Accept:
            'application/activity+json,application/ld+json,application/json'
        })
      const obj = res.body
      assert.strictEqual(obj.type, 'Service')
      assert.strictEqual(obj.name, 'One Page Pub')
      assert.strictEqual(obj.id, `${LOCAL_ORIGIN}/`)
      assert.strictEqual(obj.preferredUsername, `${LOCAL_HOST}`)
    })
  })

  describe('Registration', () => {
    it('can get a registration form', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/register`))
        .set('Host', LOCAL_HOST)
      const body = res.text
      assert.strictEqual(res.status, 200)
      assert.strictEqual(
        res.headers['content-type'],
        'text/html; charset=utf-8'
      )
      assert(body.includes('<form'))
      assert(body.includes('name="username"'))
      assert(body.includes('name="password"'))
      assert(body.includes('name="confirmation"'))
    })

    it('can register a user', async () => {
      const username = 'testuser1'
      const password = 'testpassword1'
      const res = await request.post(localPath(`${LOCAL_ORIGIN}/register`))
        .set('Host', LOCAL_HOST)
        .set({ 'Content-Type': 'application/x-www-form-urlencoded' })
        .send(querystring.stringify({
          username,
          password,
          confirmation: password
        }))
      const body = res.text
      assert.strictEqual(
        res.status,
        200,
        `Bad status code ${res.status}: ${body}`
      )
      assert.strictEqual(
        res.headers['content-type'],
        'text/html; charset=utf-8'
      )
      assert(body.includes('Registered'))
      assert(body.includes(username))
      assert(body.match('<span class="token">.+?</span>'))
    })
  })

  describe('Webfinger', () => {
    let username = null
    before(async () => {
      [username] = await registerUser()
    })
    it('can get information about a user', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/.well-known/webfinger?resource=acct:${username}@${LOCAL_HOST}`))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      assert.strictEqual(
        res.headers['content-type'],
        'application/jrd+json; charset=utf-8'
      )
      const obj = res.body
      assert.strictEqual(
        obj.subject,
        `acct:${username}@${LOCAL_HOST}`
      )
      assert.strictEqual(obj.links[0].rel, 'self')
      assert.strictEqual(obj.links[0].type, 'application/activity+json')
      assert(
        obj.links[0].href.startsWith(`${LOCAL_ORIGIN}/person/`)
      )
    })
  })

  describe('Actor endpoint', () => {
    let username = null
    let actorId = null
    let actorRes = null
    let actorBody = null
    let actorObj = null

    before(async () => {
      [username] = await registerUser()
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/.well-known/webfinger?resource=acct:${username}@${LOCAL_HOST}`))
        .set('Host', LOCAL_HOST)
      const obj = res.body
      actorId = obj.links[0].href
      actorRes = await request.get(localPath(actorId))
        .set('Host', LOCAL_HOST)
      actorBody = actorRes.text
      actorObj = actorRes.status === 200 ? JSON.parse(actorBody) : null
    })

    it('can fetch the actor endpoint', async () => {
      assert.strictEqual(
        actorRes.status,
        200,
        `Bad status code ${actorRes.status}: ${actorBody}`
      )
      assert.strictEqual(actorRes.headers['content-type'], AS2_MEDIA_TYPE)
    })

    it('has the as2 @context', () => {
      assert(actorObj['@context'])
      assert.notEqual(-1, actorObj['@context'].indexOf(AS2_CONTEXT))
    })

    it('has the security @context', () => {
      assert(actorObj['@context'])
      assert.notEqual(
        -1,
        actorObj['@context'].indexOf('https://w3id.org/security/v1')
      )
    })

    it('has the blocked @context', () => {
      assert(actorObj['@context'])
      assert(
        actorObj['@context'].includes(
          'https://purl.archive.org/socialweb/blocked'
        )
      )
    })

    it('has the pending @context', () => {
      assert(actorObj['@context'])
      assert(
        actorObj['@context'].includes(
          'https://purl.archive.org/socialweb/pending'
        )
      )
    })

    it('has the correct id', () => {
      assert.strictEqual(actorObj.id, actorId)
    })

    it('has the correct type', () => {
      assert.strictEqual(actorObj.type, 'Person')
    })

    it('has the correct name', () => {
      assert.strictEqual(actorObj.name, username)
    })

    it('has a valid inbox', () => {
      assert.equal('string', typeof actorObj.inbox)
      assert(
        actorObj.inbox.startsWith(
          `${LOCAL_ORIGIN}/orderedcollection/`
        )
      )
    })

    it('has a valid outbox', () => {
      assert.equal('string', typeof actorObj.outbox)
      assert(
        actorObj.outbox.startsWith(
          `${LOCAL_ORIGIN}/orderedcollection/`
        )
      )
    })

    it('has a valid followers', () => {
      assert.equal('string', typeof actorObj.followers)
      assert(
        actorObj.followers.startsWith(
          `${LOCAL_ORIGIN}/orderedcollection/`
        )
      )
    })

    it('has a valid following', () => {
      assert.equal('string', typeof actorObj.following)
      assert(
        actorObj.following.startsWith(
          `${LOCAL_ORIGIN}/orderedcollection/`
        )
      )
    })

    it('has a valid liked', () => {
      assert.equal('string', typeof actorObj.liked)
      assert(
        actorObj.liked.startsWith(
          `${LOCAL_ORIGIN}/orderedcollection/`
        )
      )
    })

    it('has a blocked property', () => {
      assert.equal('object', typeof actorObj.blocked)
      assert.equal('string', typeof actorObj.blocked.id)
      assert(
        actorObj.blocked.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollection/`
        )
      )
    })

    it('has a pendingFollowers property', () => {
      assert.equal('object', typeof actorObj.pendingFollowers)
      assert.equal('string', typeof actorObj.pendingFollowers.id)
      assert(
        actorObj.pendingFollowers.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollection/`
        )
      )
    })

    it('has a pendingFollowing property', () => {
      assert.equal('object', typeof actorObj.pendingFollowing)
      assert.equal('string', typeof actorObj.pendingFollowing.id)
      assert(
        actorObj.pendingFollowing.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollection/`
        )
      )
    })

    it('has a public key', () => {
      assert(actorObj.publicKey)
      assert.equal('object', typeof actorObj.publicKey)
      assert.equal('string', typeof actorObj.publicKey.id)
      assert(
        actorObj.publicKey.id.startsWith(`${LOCAL_ORIGIN}/cryptographickey/`)
      )
      assert.equal('string', typeof actorObj.publicKey.type)
      assert.equal('CryptographicKey', actorObj.publicKey.type)
      assert.equal('string', typeof actorObj.publicKey.owner)
      assert.equal(actorObj.publicKey.owner, actorId)
    })

    it('has an endpoints property', () => {
      assert(actorObj.endpoints)
      assert.equal('object', typeof actorObj.endpoints)
    })

    it('has an proxyUrl endpoint', () => {
      assert(actorObj.endpoints)
      assert.equal('object', typeof actorObj.endpoints)
      assert.equal('string', typeof actorObj.endpoints.proxyUrl)
    })
  })

  describe('Actor streams', () => {
    let actor = null
    let token = null
    let token2 = null
    before(async () => {
      [actor, token] = await registerActor();
      [, token2] = await registerActor()
    })
    it('can get actor inbox', async () => {
      const res = await request.get(localPath(actor.inbox))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
      const obj = res.body
      assert.strictEqual(obj.id, actor.inbox)
      assert.strictEqual(obj.type, 'OrderedCollection')
      assert.strictEqual(obj.totalItems, 0)
      assert(obj.nameMap?.en)
      assert(obj.first)
      assert(
        obj.first.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollectionpage/`
        )
      )
    })
    it('can get actor outbox', async () => {
      const res = await request.get(localPath(actor.outbox))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
      const obj = res.body
      assert.strictEqual(obj.id, actor.outbox)
      assert.strictEqual(obj.type, 'OrderedCollection')
      assert.strictEqual(obj.totalItems, 0)
      assert(obj.nameMap?.en)
      assert(obj.first)
      assert(
        obj.first.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollectionpage/`
        )
      )
    })
    it('can get actor followers', async () => {
      const res = await request.get(localPath(actor.followers))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
      const obj = res.body
      assert.strictEqual(obj.id, actor.followers)
      assert.strictEqual(obj.type, 'OrderedCollection')
      assert.strictEqual(obj.totalItems, 0)
      assert(obj.nameMap?.en)
      assert(obj.first)
      assert(
        obj.first.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollectionpage/`
        )
      )
    })
    it('can get actor following', async () => {
      const res = await request.get(localPath(actor.following))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
      const obj = res.body
      assert.strictEqual(obj.id, actor.following)
      assert.strictEqual(obj.type, 'OrderedCollection')
      assert.strictEqual(obj.totalItems, 0)
      assert(obj.nameMap?.en)
      assert(obj.first)
      assert(
        obj.first.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollectionpage/`
        )
      )
    })
    it('can get actor liked', async () => {
      const res = await request.get(localPath(actor.liked))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
      const obj = res.body
      assert.strictEqual(obj.id, actor.liked)
      assert.strictEqual(obj.type, 'OrderedCollection')
      assert.strictEqual(obj.totalItems, 0)
      assert(obj.nameMap?.en)
      assert(obj.first)
      assert(
        obj.first.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollectionpage/`
        )
      )
    })

    it('cannot get actor blocked without authentication', async () => {
      const res = await request.get(localPath(actor.blocked.id))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 401)
    })

    it('cannot get actor blocked with other user authentication', async () => {
      const res = await request.get(localPath(actor.blocked.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token2}`
        })
      assert.strictEqual(res.status, 403)
    })

    it('can get actor blocked with authentication', async () => {
      const res = await request.get(localPath(actor.blocked.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token}`
        })
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
      const obj = res.body
      assert.strictEqual(obj.id, actor.blocked.id)
      assert.strictEqual(obj.type, 'OrderedCollection')
      assert.strictEqual(obj.totalItems, 0)
      assert(obj.nameMap?.en)
      assert(obj.first)
      assert(
        obj.first.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollectionpage/`
        )
      )
    })

    it('cannot get actor pendingFollowers without authentication', async () => {
      const res = await request.get(localPath(actor.pendingFollowers.id))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 401)
    })

    it('cannot get actor pendingFollowers with other user authentication', async () => {
      const res = await request.get(localPath(actor.pendingFollowers.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token2}`
        })
      assert.strictEqual(res.status, 403)
    })

    it('can get actor pendingFollowers', async () => {
      const res = await request.get(localPath(actor.pendingFollowers.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token}`
        })
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
      const obj = res.body
      assert.strictEqual(obj.id, actor.pendingFollowers.id)
      assert.strictEqual(obj.type, 'OrderedCollection')
      assert.strictEqual(obj.totalItems, 0)
      assert(obj.nameMap?.en)
      assert(obj.first)
      assert(
        obj.first.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollectionpage/`
        )
      )
    })

    it('cannot get actor pendingFollowing without authentication', async () => {
      const res = await request.get(localPath(actor.pendingFollowing.id))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 401)
    })

    it('cannot get actor pendingFollowing with other user authentication', async () => {
      const res = await request.get(localPath(actor.pendingFollowing.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token2}`
        })
      assert.strictEqual(res.status, 403)
    })

    it('can get actor pendingFollowing', async () => {
      const res = await request.get(localPath(actor.pendingFollowing.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token}`
        })
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
      const obj = res.body
      assert.strictEqual(obj.id, actor.pendingFollowing.id)
      assert.strictEqual(obj.type, 'OrderedCollection')
      assert.strictEqual(obj.totalItems, 0)
      assert(obj.nameMap?.en)
      assert(obj.first)
      assert(
        obj.first.id.startsWith(
          `${LOCAL_ORIGIN}/orderedcollectionpage/`
        )
      )
    })
  })

  describe('Post to outbox', () => {
    let actor = null
    let token = null
    let res = null
    let body = null
    let obj = null

    const activity = {
      '@context': AS2_CONTEXT,
      type: 'IntransitiveActivity',
      to: PUBLIC
    }

    before(async () => {
      [actor, token] = await registerActor()
      res = await request.post(localPath(actor.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type': AS2_MEDIA_TYPE,
          Authorization: `Bearer ${token}`
        })
        .send(activity)
      body = res.text
      obj = JSON.parse(body)
    })
    it('has the correct HTTP response', async () => {
      assert.strictEqual(
        res.status,
        201,
        `Bad status code ${res.status}: ${body}`
      )
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
    })

    it('exposes the Location header to CORS clients', async () => {
      assert.strictEqual(
        res.headers['access-control-expose-headers'],
        'Location'
      )
    })

    it('has an object id', async () => {
      assert(obj.id)
    })

    it('has the correct object type', async () => {
      assert.strictEqual(obj.type, activity.type)
    })

    it('has the correct addressees', async () => {
      assert.strictEqual(idOf(obj.to), activity.to)
    })

    it("appears in the actor's inbox", async () => {
      const inbox = (await request.get(localPath(actor.inbox))
        .set('Host', LOCAL_HOST)).body
      const inboxPage = await getObject(inbox.first.id, token)
      assert(inboxPage.orderedItems.some((act) => act.id === obj.id))
    })

    it("appears in the actor's outbox", async () => {
      const outbox = (await request.get(localPath(actor.outbox))
        .set('Host', LOCAL_HOST)).body
      const outboxPage = (await request.get(localPath(outbox.first.id))
        .set('Host', LOCAL_HOST)).body
      assert(outboxPage.orderedItems.some((act) => act.id === obj.id))
    })
  })

  describe('Post to outbox with application/ld+json', () => {
    let actor = null
    let token = null
    let res = null
    let body = null
    let obj = null

    const activity = {
      '@context': AS2_CONTEXT,
      type: 'IntransitiveActivity',
      to: PUBLIC
    }

    before(async () => {
      [actor, token] = await registerActor()
      res = await request.post(localPath(actor.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type':
            'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
          Authorization: `Bearer ${token}`
        })
        .send(activity)
      body = res.text
      obj = JSON.parse(body)
    })
    it('has the correct HTTP response', async () => {
      assert.strictEqual(
        res.status,
        201,
        `Bad status code ${res.status}: ${body}`
      )
      assert.strictEqual(res.headers['content-type'], AS2_MEDIA_TYPE)
    })

    it('has an object id', async () => {
      assert(obj.id)
    })

    it('has the correct object type', async () => {
      assert.strictEqual(obj.type, activity.type)
    })

    it('has the correct addressees', async () => {
      assert.strictEqual(idOf(obj.to), activity.to)
    })

    it("appears in the actor's inbox", async () => {
      const inbox = (await request.get(localPath(actor.inbox))
        .set('Host', LOCAL_HOST)).body
      const inboxPage = await getObject(inbox.first.id, token)
      assert(inboxPage.orderedItems.some((act) => act.id === obj.id))
    })

    it("appears in the actor's outbox", async () => {
      const outbox = (await request.get(localPath(actor.outbox))
        .set('Host', LOCAL_HOST)).body
      const outboxPage = (await request.get(localPath(outbox.first.id))
        .set('Host', LOCAL_HOST)).body
      assert(outboxPage.orderedItems.some((act) => act.id === obj.id))
    })
  })

  describe('Filter collections', () => {
    let actor1 = null
    let token1 = null
    let token2 = null
    let activity = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [, token2] = await registerActor()
      const input = {
        '@context': AS2_CONTEXT,
        type: 'IntransitiveActivity',
        to: [actor1.id]
      }
      const res = await request.post(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type':
            'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
          Authorization: `Bearer ${token1}`
        })
        .send(input)
      const body = res.text
      activity = JSON.parse(body)
    })

    it('author can see own private activity', async () => {
      const outbox = (await request.get(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token1}`
        })).body
      const outboxPage = (await request.get(localPath(outbox.first.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token1}`
        })).body
      assert(outboxPage.orderedItems.some((val) => val.id === activity.id))
    })

    it('others cannot see a private activity', async () => {
      const outbox = (await request.get(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token2}`
        })).body
      const outboxPage = (await request.get(localPath(outbox.first.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token2}`
        })).body
      assert(outboxPage.orderedItems.every((val) => val.id !== activity.id))
    })
  })

  describe('Follow Activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let follow = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      follow = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: actor2.id,
        type: 'Follow',
        object: actor2.id
      })
    })

    it('has an id', () => {
      assert(follow.id)
    })

    it('has the right object', () => {
      assert.strictEqual(follow.object.id, actor2.id)
    })

    it('has the right type', () => {
      assert.strictEqual(follow.type, 'Follow')
    })

    it("appears in the actor's pending following", async () => {
      assert(await isInStream(actor1.pendingFollowing, follow, token1))
    })

    it("appears in the other's pending followers", async () => {
      assert(await isInStream(actor2.pendingFollowers, follow, token2))
    })

    it("does not put the actor in the other's followers", async () => {
      assert(!(await isInStream(actor2.followers, actor1, token2)))
    })

    it("does not put the other in the actor's following", async () => {
      assert(!(await isInStream(actor1.following, actor2, token1)))
    })
  })

  describe('Accept Follow Activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let follow = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      follow = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: actor2.id,
        type: 'Follow',
        object: actor2.id
      })
      await settle()
      await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: actor1.id,
        type: 'Accept',
        object: follow.id
      })
      await settle()
    })

    it("puts the actor in the other's followers", async () => {
      assert(await isInStream(actor2.followers, actor1, token2))
    })

    it("puts the other in the actor's following", async () => {
      assert(await isInStream(actor1.following, actor2, token1))
    })

    it('distributes to the actor when the other posts to followers', async () => {
      const createNote = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: actor2.followers,
        type: 'Note',
        contentMap: {
          en: 'Hello, world!'
        }
      })
      await settle()
      assert(await isInStream(actor1.inbox, createNote, token1))
    })

    it('distributes to the actor when the other posts to public', async () => {
      const createNote = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: PUBLIC,
        type: 'Note',
        contentMap: {
          en: 'Hello, world!'
        }
      })
      await settle()
      assert(await isInStream(actor1.inbox, createNote, token1))
    })
  })

  describe('Reject Follow Activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let follow = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      follow = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: actor2.id,
        type: 'Follow',
        object: actor2.id
      })
      await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        type: 'Reject',
        object: follow.id
      })
    })

    it("does not appear in the actor's pending following", async () => {
      assert(!(await isInStream(actor1.pendingFollowing, follow, token1)))
    })

    it("does not appear in the other's pending followers", async () => {
      assert(!(await isInStream(actor2.pendingFollowers, follow, token2)))
    })

    it("does not put the actor in the other's followers", async () => {
      assert(!(await isInStream(actor2.followers, actor1, token2)))
    })

    it("does not put the other in the actor's following", async () => {
      assert(!(await isInStream(actor1.following, actor2, token1)))
    })

    it('does not distribute to the actor when the other posts to followers', async () => {
      const createNote = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: actor2.followers,
        type: 'Note',
        contentMap: {
          en: 'Hello, world!'
        }
      })
      assert(!(await isInStream(actor1.inbox, createNote, token1)))
    })

    it('does not distribute to the actor when the other posts to public', async () => {
      const createNote = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: PUBLIC,
        type: 'Note',
        contentMap: {
          en: 'Hello, world!'
        }
      })
      assert(!(await isInStream(actor1.inbox, createNote, token1)))
    })
  })

  describe('Create Activity', () => {
    let actor1 = null
    let token1 = null
    let activity = null
    const content = 'My dog has fleas.'
    before(async () => {
      [actor1, token1] = await registerActor()
      const source = {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          type: 'Note',
          content
        }
      }
      const res = await request.post(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type':
            'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
          Authorization: `Bearer ${token1}`
        })
        .send(source)
      const body = res.text
      activity = JSON.parse(body)
    })
    it('has a new object ID', async () => {
      assert.equal('object', typeof activity.object)
      assert.equal('string', typeof activity.object.id)
    })
    it('can fetch the new note', async () => {
      assert.equal('object', typeof activity.object)
      assert.equal('string', typeof activity.object.id)
      const res = await request.get(localPath(activity.object.id))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token1}`
        })
      assert.equal(200, res.status)
      const fetched = res.body
      assert.equal(activity.object?.id, fetched.id)
      assert.equal('Note', fetched.type)
      assert.equal(content, fetched.content)
      assert.equal('string', typeof fetched.published)
      assert.equal('string', typeof fetched.updated)
    })
  })

  describe('Update Activity', () => {
    let actor1 = null
    let token1 = null
    let created = null
    let updated = null
    const content = 'My dog has fleas.'
    const contentMap = {
      en: content,
      fr: 'Mon chien a des puces.'
    }
    before(async () => {
      [actor1, token1] = await registerActor()
      const source = {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          type: 'Note',
          content
        }
      }
      const res = await request.post(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type':
            'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
          Authorization: `Bearer ${token1}`
        })
        .send(source)
      created = res.body
    })
    it('can update the note', async () => {
      const updateSource = {
        '@context': AS2_CONTEXT,
        type: 'Update',
        object: {
          id: created.object.id,
          content: null,
          contentMap
        }
      }
      const updateRes = await request.post(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type':
            'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
          Authorization: `Bearer ${token1}`
        })
        .send(updateSource)
      const updateBody = updateRes.text
      assert.equal(
        201,
        updateRes.status,
        `Bad status code ${updateRes.status} ${updateBody}`
      )
      updated = JSON.parse(updateBody)
      assert.ok(updated.id)
      assert.equal('Update', updated.type)
      assert.ok(updated.object)
    })
    it('has the same object id', async () => {
      assert.equal(created.object.id, updated.object.id)
    })
    it('has the previous type', async () => {
      assert.equal('Note', updated.object.type)
    })
    it('has the new property', async () => {
      assert('contentMap' in updated.object)
      assert.equal(contentMap.en, updated.object?.contentMap?.en)
      assert.equal(contentMap.fr, updated.object?.contentMap?.fr)
    })
    it("doesn't have the old property", async () => {
      assert(!('content' in updated.object))
    })
    it('has the same published property', async () => {
      assert.equal(updated.object.published, created.object.published)
    })
    it('has a new updated property', async () => {
      assert.notEqual(updated.object.updated, created.object.updated)
    })
    it('can fetch the updated note', async () => {
      const res = await request.get(localPath(updated.object.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })
      const fetched = res.body
      assert.equal(updated.object.id, fetched.id)
      assert.equal('Note', fetched.type)
      assert.equal(contentMap.en, fetched.contentMap.en)
      assert.equal(contentMap.fr, fetched.contentMap.fr)
      assert(!('content' in fetched))
    })
  })

  describe('Delete Activity', () => {
    let actor1 = null
    let token1 = null
    let created = null
    let deleted = null
    before(async () => {
      [actor1, token1] = await registerActor()
      const source = {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          type: 'Note',
          content: 'My dog has fleas.'
        }
      }
      const res = await request.post(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type':
            'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
          Authorization: `Bearer ${token1}`
        })
        .send(source)
      created = res.body
      const deleteSource = {
        '@context': AS2_CONTEXT,
        type: 'Delete',
        object: created.object.id
      }
      const deleteRes = await request.post(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type':
            'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
          Authorization: `Bearer ${token1}`
        })
        .send(deleteSource)
      deleted = deleteRes.body
    })
    it('has the same object id', async () => {
      assert.equal(created.object.id, deleted.object.id)
    })
    it('is a Tombstone', async () => {
      assert.equal('Tombstone', deleted.object.type)
    })
    it('has a summaryMap property', async () => {
      assert.ok(deleted.object, 'No object')
      assert.ok(deleted.object.summaryMap, 'No summaryMap')
      assert.ok(deleted.object?.summaryMap?.en, 'No en in summaryMap')
    })
    it('can fetch the Tombstone', async () => {
      const res = await request.get(localPath(deleted.object.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })
      assert.equal(410, res.status)
      const fetched = res.body
      assert.equal(deleted.object.id, fetched.id)
      assert.equal('Tombstone', fetched.type)
      assert.equal('Note', fetched.formerType)
      assert(fetched.deleted)
      assert(fetched.updated)
      assert(fetched.published)
      assert(fetched.summaryMap?.en)
    })
  })

  describe('Add Activity', () => {
    let actor1 = null
    let token1 = null
    let createdCollection = null
    let createdNote = null
    before(async () => {
      [actor1, token1] = await registerActor()
      createdNote = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Buy some milk'
          }
        }
      })
      createdCollection = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          type: 'Collection',
          nameMap: {
            en: 'TODO list'
          },
          items: []
        }
      })
      await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Add',
        object: createdNote.object.id,
        target: createdCollection.object.id
      })
    })
    it('adds an object to a collection', async () => {
      const res = await request.get(localPath(createdCollection.object.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })
      const fetched = res.body
      assert(fetched.items.some((item) => item.id === createdNote.object.id))
    })
  })

  describe('Remove Activity', () => {
    let actor1 = null
    let token1 = null
    let createdCollection = null
    let createdNote1 = null
    let createdNote2 = null
    before(async () => {
      [actor1, token1] = await registerActor()
      createdNote1 = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Buy some milk'
          }
        }
      })
      createdNote2 = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Clean the garage'
          }
        }
      })
      createdCollection = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          type: 'Collection',
          nameMap: {
            en: 'TODO list'
          },
          items: []
        }
      })
      await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Add',
        object: createdNote1.object.id,
        target: createdCollection.object.id
      })
      await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Add',
        object: createdNote2.object.id,
        target: createdCollection.object.id
      })
      await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        type: 'Remove',
        object: createdNote1.object.id,
        target: createdCollection.object.id
      })
    })
    it('removes an object from a collection', async () => {
      const res = await request.get(localPath(createdCollection.object.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })
      const fetched = res.body
      assert(fetched.items.every((item) => item.id !== createdNote1.object.id))
    })
    it('leaves other objects in the collection', async () => {
      const res = await request.get(localPath(createdCollection.object.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })
      const fetched = res.body
      assert(fetched.items.some((item) => item.id === createdNote2.object.id))
    })
  })

  describe('Like Activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let createdNote1 = null
    let liked = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      createdNote1 = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'My dog has fleas.'
          }
        }
      })
      liked = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Like',
        object: createdNote1.object.id
      })
    })

    it("appears in the object's likes", async () => {
      const note1 = (await request.get(localPath(createdNote1.object.id))
        .set('Host', LOCAL_HOST)).body
      const likes = (await request.get(localPath(note1.likes.id))
        .set('Host', LOCAL_HOST)).body
      const likesPage = (await request.get(localPath(likes.first.id))
        .set('Host', LOCAL_HOST)).body
      assert(
        likesPage.orderedItems.some((activity) => activity.id === liked.id)
      )
    })

    it("object's likes count is 1", async () => {
      const note1 = (await request.get(localPath(createdNote1.object.id))
        .set('Host', LOCAL_HOST)).body
      const likes = (await request.get(localPath(note1.likes.id))
        .set('Host', LOCAL_HOST)).body
      assert.equal(likes.totalItems, 1)
    })

    it("appears in the liking actor's liked stream", async () => {
      const likedStream = (await request.get(localPath(actor2.liked))
        .set('Host', LOCAL_HOST)).body
      const likedPage = (await request.get(localPath(likedStream.first.id))
        .set('Host', LOCAL_HOST)).body
      assert(
        likedPage.orderedItems.some((obj) => obj.id === createdNote1.object.id)
      )
    })

    it("actor's liked count is 1", async () => {
      const likedStream = (await request.get(localPath(actor2.liked))
        .set('Host', LOCAL_HOST)).body
      assert.equal(likedStream.totalItems, 1)
    })
  })

  describe('Block Activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        type: 'Follow',
        object: actor1.id
      })
      await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [actor2.id],
        type: 'Block',
        object: actor2.id
      })
    })

    it("other appears in the actor's blocked", async () => {
      const blockedStream = (await request.get(localPath(actor1.blocked.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      const blockedPage = (await request.get(localPath(blockedStream.first.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      assert(blockedPage.orderedItems.some((actor) => actor.id === actor2.id))
    })

    it("other does not appear in the actor's followers", async () => {
      const followersStream = (await request.get(localPath(actor1.followers))
        .set('Host', LOCAL_HOST)).body
      const followersPage = (await request.get(localPath(followersStream.first.id))
        .set('Host', LOCAL_HOST)).body
      assert(
        followersPage.orderedItems.every((actor) => actor.id !== actor2.id)
      )
    })

    it("actor does not appear in the other's following", async () => {
      const followingStream = (await request.get(localPath(actor2.following))
        .set('Host', LOCAL_HOST)).body
      const followingPage = (await request.get(localPath(followingStream.first.id))
        .set('Host', LOCAL_HOST)).body
      assert(
        followingPage.orderedItems.every((actor) => actor.id !== actor1.id)
      )
    })

    it("other can't send to actor", async () => {
      const created = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [actor1.id],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello there.'
          }
        }
      })
      const inboxStream = (await request.get(localPath(actor1.inbox))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      const inboxPage = (await request.get(localPath(inboxStream.first.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      assert(
        inboxPage.orderedItems.every((obj) => obj.id !== created.object.id)
      )
    })

    it("other can't like actor note", async () => {
      const created1 = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: PUBLIC,
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Here are my thoughts.'
          }
        }
      })
      const res = await request.post(localPath(actor2.outbox))
        .set('Host', LOCAL_HOST)
        .set({
          Authorization: `Bearer ${token2}`,
          'Content-Type':
            'application/ld+json; profile="https://www.w3.org/ns/activitystreams"'
        })
        .send({
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Like',
          object: created1.object.id
        })
      assert.strictEqual(res.status, 400)
    })

    it("other can't read actor profile", async () => {
      const res = await request.get(localPath(actor1.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token2}` })
      assert.strictEqual(res.status, 403)
    })

    it("other can't read actor outbox", async () => {
      const res = await request.get(localPath(actor1.outbox))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token2}` })
      assert.strictEqual(res.status, 403)
    })

    it("other can't read actor note", async () => {
      const created = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: PUBLIC,
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello there.'
          }
        }
      })
      const res = await request.get(localPath(created.object.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token2}` })
      assert.strictEqual(res.status, 403)
    })
  })

  describe('replies collection', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let createNote = null
    let createReply = null

    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      createNote = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello world!'
          }
        }
      })
      createReply = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Create',
        object: {
          inReplyTo: createNote.object.id,
          type: 'Note',
          contentMap: {
            en: 'Hello back!'
          }
        }
      })
    })

    it("reply appears in original's replies", async () => {
      const repliesStream = (await request.get(localPath(createNote.object.replies.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      const repliesPage = (await request.get(localPath(repliesStream.first.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      assert(
        repliesPage.orderedItems.some(
          (reply) => reply.id === createReply.object.id
        )
      )
    })
  })

  describe('Announce activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let createNote = null
    let announce = null

    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      createNote = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello world!'
          }
        }
      })
      announce = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Announce',
        object: createNote.object.id
      })
    })

    it("Announce appears in original's shares", async () => {
      const sharesStream = (await request.get(localPath(createNote.object.shares.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      const sharesPage = (await request.get(localPath(sharesStream.first.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      assert(sharesPage.orderedItems.some((share) => share.id === announce.id))
    })
  })

  describe('Undo Like activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let createNote = null
    let like = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      createNote = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello world!'
          }
        }
      })
      like = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Like',
        object: createNote.object.id
      })
      await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Undo',
        object: like.id
      })
    })

    it("object is not in actor's liked", async () => {
      const likedStream = (await request.get(localPath(actor2.liked))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token2}` })).body
      const likedPage = (await request.get(localPath(likedStream.first.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token2}` })).body
      assert(
        likedPage.orderedItems.every((obj) => obj.id !== createNote.object.id)
      )
    })

    it("like activity is not in object's likes", async () => {
      const likesStream = (await request.get(localPath(createNote.object.likes.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      const likesPage = (await request.get(localPath(likesStream.first.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token1}` })).body
      assert(likesPage.orderedItems.every((act) => act.id !== like.id))
    })
  })

  describe('Undo Block activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let block = null
    let createNote = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      block = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Block',
        object: actor2.id
      })
      createNote = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello world!'
          }
        }
      })
      await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Undo',
        object: block.id
      })
    })

    it("other is not in actor's blocked", async () => {
      const actorInBlocked = await isInStream(actor1.blocked, actor2, token1)
      assert(!actorInBlocked)
    })

    it('other can fetch actor content', async () => {
      const note = await request.get(localPath(createNote.object.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token2}` })
      assert(note.ok)
    })

    it('other can fetch actor profile', async () => {
      const profile = await request.get(localPath(actor1.id))
        .set('Host', LOCAL_HOST)
        .set({ Authorization: `Bearer ${token2}` })
      assert(profile.ok)
    })

    it('other can follow actor', async () => {
      const follow = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        type: 'Follow',
        object: actor1.id
      })
      assert(follow.id)
    })

    it('other can reply to actor', async () => {
      const reply = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        object: {
          inReplyTo: createNote.object.id,
          type: 'Note',
          contentMap: {
            en: 'Hello back!'
          }
        }
      })
      assert(reply.id)
    })
  })

  describe('Undo Follow activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let follow = null

    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      follow = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: actor2.id,
        type: 'Follow',
        object: actor2.id
      })
      await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: actor1.id,
        type: 'Accept',
        object: follow.id
      })
      await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Undo',
        object: follow.id
      })
    })

    it("other is not in actor's following", async () => {
      assert(!(await isInStream(actor1.following, actor2)))
    })

    it("actor is not in other's followers", async () => {
      assert(!(await isInStream(actor2.followers, actor1)))
    })

    it('actor does not receive public posts', async () => {
      const createPublic = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello world!'
          }
        }
      })
      await settle()
      assert(!(await isInStream(actor1.inbox, createPublic, token1)))
    })

    it('actor does not receive followers-only posts', async () => {
      const createFollowersOnly = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [actor2.followers],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello world!'
          }
        }
      })
      await settle()
      assert(!(await isInStream(actor1.inbox, createFollowersOnly, token1)))
    })
  })

  describe('Undo pending Follow activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let follow = null

    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      follow = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: actor2.id,
        type: 'Follow',
        object: actor2.id
      })
      await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: actor2.id,
        type: 'Undo',
        object: follow.id
      })
    })

    it("other is not in actor's pendingFollowing", async () => {
      assert(!(await isInStream(actor1.pendingFollowing, follow, token1)))
    })

    it("actor is not in other's pendingFollowers", async () => {
      assert(!(await isInStream(actor2.pendingFollowers, follow, token2)))
    })
  })

  describe('Undo Announce Activity', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let createNote = null
    let announce = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      createNote = await doActivity(actor1, token1, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello, world!'
          }
        }
      })
      await settle()
      announce = await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Announce',
        object: createNote.object.id
      })
      await settle()
      await doActivity(actor2, token2, {
        '@context': AS2_CONTEXT,
        to: [PUBLIC],
        type: 'Undo',
        object: announce.id
      })
      await settle()
    })

    it('correct count of shares', async () => {
      const shares = await getObject(createNote.object.shares.id, token1)
      assert.equal(shares.totalItems, 0)
    })

    it('announce not in shares', async () => {
      assert(!(await isInStream(createNote.object.shares, announce, token1)))
    })
  })

  describe('Update profile', () => {
    let actor1 = null
    let token1 = null
    let fetched = null
    before(async () => {
      [actor1, token1] = await registerActor()
      await doActivity(actor1, token1, {
        type: 'Update',
        object: {
          id: actor1.id,
          name: 'Ephemeral Test Actor',
          summaryMap: {
            en: 'Hello, I am a test actor!'
          }
        }
      })
      fetched = await getObject(actor1.id, token1)
    })

    it('actor has new name', async () => {
      assert.strictEqual(fetched.name, 'Ephemeral Test Actor')
    })

    it('actor has new summary', async () => {
      assert.strictEqual(fetched.summaryMap?.en, 'Hello, I am a test actor!')
    })
  })

  describe('Update profile with invalid data', () => {
    let actor1 = null
    let token1 = null
    const invalidUpdate = (prop) => {
      return {
        type: 'Update',
        object: {
          id: actor1.id,
          [prop]: 'INVALID'
        }
      }
    }
    before(async () => {
      [actor1, token1] = await registerActor()
    })

    it('fails on setting inbox', async () => {
      const status = await failActivity(actor1, token1, invalidUpdate('inbox'))
      assert(status >= 400 && status <= 499)
    })

    it('fails on setting followers', async () => {
      const status = await failActivity(
        actor1,
        token1,
        invalidUpdate('followers')
      )
      assert(status >= 400 && status <= 499)
    })

    it('fails on setting following', async () => {
      const status = await failActivity(
        actor1,
        token1,
        invalidUpdate('following')
      )
      assert(status >= 400 && status <= 499)
    })

    it('fails on setting liked', async () => {
      const status = await failActivity(actor1, token1, invalidUpdate('liked'))
      assert(status >= 400 && status <= 499)
    })

    it('fails on setting blocked', async () => {
      const status = await failActivity(
        actor1,
        token1,
        invalidUpdate('blocked')
      )
      assert(status >= 400 && status <= 499)
    })

    it('fails on setting pendingFollowers', async () => {
      const status = await failActivity(
        actor1,
        token1,
        invalidUpdate('pendingFollowers')
      )
      assert(status >= 400 && status <= 499)
    })

    it('fails on setting pendingFollowing', async () => {
      const status = await failActivity(
        actor1,
        token1,
        invalidUpdate('pendingFollowing')
      )
      assert(status >= 400 && status <= 499)
    })

    it('fails on setting outbox', async () => {
      const status = await failActivity(
        actor1,
        token1,
        invalidUpdate('outbox')
      )
      assert(status >= 400 && status <= 499)
    })
  })

  describe('Update profile with same data', () => {
    let actor1 = null
    let token1 = null
    const duplicateUpdate = (prop) => {
      return {
        type: 'Update',
        object: {
          id: actor1.id,
          [prop]: actor1[prop]
        }
      }
    }
    before(async () => {
      [actor1, token1] = await registerActor()
    })

    it('succeeds on setting duplicate inbox', async () => {
      let update = null
      try {
        update = await doActivity(actor1, token1, duplicateUpdate('inbox'))
      } catch (e) {
        assert(false)
      }
      assert.strictEqual(update.object?.inbox?.id, actor1.inbox)
    })

    it('succeeds on setting duplicate followers', async () => {
      const update = await doActivity(
        actor1,
        token1,
        duplicateUpdate('followers')
      )
      assert.strictEqual(update.object?.followers?.id, actor1.followers)
    })

    it('succeeds on setting duplicate following', async () => {
      const update = await doActivity(
        actor1,
        token1,
        duplicateUpdate('following')
      )
      assert.strictEqual(update.object?.following?.id, actor1.following)
    })

    it('succeeds on setting duplicate liked', async () => {
      const update = await doActivity(actor1, token1, duplicateUpdate('liked'))
      assert.strictEqual(update.object?.liked?.id, actor1.liked)
    })

    it('succeeds on setting duplicate blocked', async () => {
      const update = await doActivity(
        actor1,
        token1,
        duplicateUpdate('blocked')
      )
      assert.strictEqual(update.object?.blocked?.id, actor1.blocked?.id)
    })

    it('succeeds on setting duplicate pendingFollowers', async () => {
      const update = await doActivity(
        actor1,
        token1,
        duplicateUpdate('pendingFollowers')
      )
      assert.strictEqual(
        update.object?.pendingFollowers?.id,
        actor1.pendingFollowers?.id
      )
    })

    it('succeeds on setting duplicate pendingFollowing', async () => {
      const update = await doActivity(
        actor1,
        token1,
        duplicateUpdate('pendingFollowing')
      )
      assert.strictEqual(
        update.object?.pendingFollowing?.id,
        actor1.pendingFollowing?.id
      )
    })

    it('succeeds on setting duplicate outbox', async () => {
      const update = await doActivity(
        actor1,
        token1,
        duplicateUpdate('outbox')
      )
      assert.strictEqual(update.object?.outbox?.id, actor1.outbox)
    })
  })

  describe('Login', () => {
    let username = null
    let password = null

    before(async () => {
      [username, , password] = await registerUser()
    })

    it('can get Login page', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/login`))
        .set('Host', LOCAL_HOST)
      const body = res.text
      assert.strictEqual(res.status, 200)
      assert.strictEqual(
        res.headers['content-type'],
        'text/html; charset=utf-8'
      )
      assert(body.includes('<form'))
      assert(body.includes('name="username"'))
      assert(body.includes('name="password"'))
      assert(body.includes('type="submit"'))
    })

    it('can log in a user', async () => {
      const res = await request.post(localPath(`${LOCAL_ORIGIN}/login`))
        .set('Host', LOCAL_HOST)
        .set({ 'Content-Type': 'application/x-www-form-urlencoded' })
        .send(querystring.stringify({
          username,
          password
        }))
        .redirects(0)
      const body = res.text
      assert.strictEqual(
        res.status,
        302,
        `Bad status code ${res.status}: ${body}`
      )
      assert.ok(res.headers.location)
      assert.ok(res.headers['set-cookie'])
      const location = res.headers.location
      const cookie = res.headers['set-cookie']
      const res2 = await request.get(localPath(new URL(location, `${LOCAL_ORIGIN}/`)))
        .set('Host', LOCAL_HOST)
        .set({ Cookie: cookie })
      const body2 = res2.text
      assert.strictEqual(
        res2.status,
        200,
        `Bad status code ${res2.status}: ${body2}`
      )
      assert(body2.includes('Logged in'))
      assert(body2.includes(username))
      assert(body2.match('<span class="token">.+?</span>'))
    })
  })

  describe('Registration sets cookie', () => {
    it('can get cookie from registration', async () => {
      const username = 'testregcookie'
      const password = 'testregcookiepass'
      const reg = await request.post(localPath(`${LOCAL_ORIGIN}/register`))
        .set('Host', LOCAL_HOST)
        .set({ 'Content-Type': 'application/x-www-form-urlencoded' })
        .send(querystring.stringify({
          username,
          password,
          confirmation: password
        }))
      const text = reg.text
      assert.strictEqual(
        reg.status,
        200,
        `Bad status code ${reg.status}: ${text}`
      )
      const cookie = reg.headers['set-cookie']
      assert.ok(cookie)
      assert(cookie.some(value => value.includes('sid')))
    })
  })

  describe('OAuth discovery by actor', () => {
    let actor = null

    before(async () => {
      [actor] = await registerActor()
    })

    it('has an OAuth authorization endpoint', async () => {
      assert.ok(actor.endpoints.oauthAuthorizationEndpoint)
    })

    it('has an OAuth token endpoint', async () => {
      assert.ok(actor.endpoints.oauthTokenEndpoint)
    })
  })

  describe('Cannot overwrite object properties', () => {
    let actor = null
    let token = null
    let object = null
    before(async () => {
      [actor, token] = await registerActor()
      const activity = await doActivity(actor, token, {
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello, World!'
          }
        }
      })
      object = activity.object
    })

    it('cannot change id', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          id: 'https://example.com/object/1'
        })
      )
    })

    it('cannot change replies', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          replies: 'https://example.com/collection/3'
        })
      )
    })

    it('cannot change likes', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          likes: 'https://example.com/collection/4'
        })
      )
    })

    it('cannot change shares', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          shares: 'https://example.com/collection/5'
        })
      )
    })

    it('cannot change published', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          published: '20230920T00:00:00Z'
        })
      )
    })

    it('cannot change updated', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          updated: '20230920T00:00:00Z'
        })
      )
    })

    it('cannot change attributedTo', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          attributedTo: 'https://example.com/user/3'
        })
      )
    })
  })

  describe('Cannot overwrite collection properties', () => {
    let actor = null
    let token = null
    let object = null
    before(async () => {
      [actor, token] = await registerActor()
      object = actor.followers
    })

    it('cannot change first', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          first: 'https://example.com/object/1'
        })
      )
    })

    it('cannot change last', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          last: 'https://example.com/collection/3'
        })
      )
    })

    it('cannot change current', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          current: 'https://example.com/collection/4'
        })
      )
    })

    it('cannot change items', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          items: ['https://example.com/foo/bar']
        })
      )
    })

    it('cannot change orderedItems', async () => {
      assert(
        await cantUpdate(actor, token, object, {
          orderedItems: ['https://example.com/foo/bar']
        })
      )
    })

    it('cannot change totalItems', async () => {
      assert(await cantUpdate(actor, token, object, { totalItems: 69 }))
    })
  })

  describe('Cannot overwrite collection page properties', () => {
    let actor = null
    let token = null
    before(async () => {
      [actor, token] = await registerActor()
    })

    it('cannot change next', async () => {
      const coll = await getObject(actor.followers, token)
      const object = await getObject(coll.first.id, token)
      assert(
        await cantUpdate(actor, token, object, {
          next: 'https://example.com/object/1'
        })
      )
    })

    it('cannot change prev', async () => {
      const coll = await getObject(actor.followers, token)
      const object = await getObject(coll.first.id, token)
      assert(
        await cantUpdate(actor, token, object, {
          prev: 'https://example.com/collection/3'
        })
      )
    })

    it('cannot change partOf', async () => {
      const coll = await getObject(actor.followers, token)
      const object = await getObject(coll.first.id, token)
      assert(
        await cantUpdate(actor, token, object, {
          partOf: 'https://example.com/collection/25'
        })
      )
    })

    it('cannot change items', async () => {
      const coll = await getObject(actor.followers, token)
      const object = await getObject(coll.first.id, token)
      assert(
        await cantUpdate(actor, token, object, {
          items: ['https://example.com/foo/bar']
        })
      )
    })

    it('cannot change orderedItems', async () => {
      const coll = await getObject(actor.followers, token)
      const object = await getObject(coll.first.id, token)
      assert(
        await cantUpdate(actor, token, object, {
          orderedItems: ['https://example.com/foo/bar']
        })
      )
    })

    it('cannot change startIndex', async () => {
      const coll = await getObject(actor.followers, token)
      const object = await getObject(coll.first.id, token)
      assert(await cantUpdate(actor, token, object, { startIndex: 50 }))
    })
  })

  describe('Multiple activity types', () => {
    let actor = null
    let token = null
    let activity = null
    before(async () => {
      [actor, token] = await registerActor()
    })
    it('can post an activity with multiple types', async () => {
      activity = await doActivity(actor, token, {
        '@context': [
          AS2_CONTEXT,
          {
            Meditate: {
              '@type': '@id'
            }
          }
        ],
        type: ['Meditate', 'IntransitiveActivity']
      })
      assert.ok(activity)
    })
    it('activity has multiple types', async () => {
      assert(Array.isArray(activity.type))
      assert(activity.type.includes('Meditate'))
      assert(activity.type.includes('IntransitiveActivity'))
    })
    it('can fetch new activity', async () => {
      const act2 = await getObject(activity.id, token)
      assert(Array.isArray(act2.type))
      assert(act2.type.includes('Meditate'))
      assert(act2.type.includes('IntransitiveActivity'))
    })
  })

  describe('Implicit create', () => {
    let actor = null
    let token = null
    before(async () => {
      [actor, token] = await registerActor()
    })
    it('known type is wrapped a Create activity', async () => {
      const activity = await doActivity(actor, token, {
        type: 'Note',
        contentMap: {
          en: 'Hello, World!'
        }
      })
      assert.ok(activity.id)
      assert.strictEqual(activity.type, 'Create')
      assert.ok(activity.object)
      assert.strictEqual(activity.object.type, 'Note')
      assert.ok(activity.object.contentMap)
      assert.strictEqual(activity.object.contentMap.en, 'Hello, World!')
    })

    it('extension type with known object type is wrapped', async () => {
      const activity = await doActivity(actor, token, {
        '@context': [
          AS2_CONTEXT,
          {
            test: 'https://evanp.github.io/onepage.pub/test#',
            Salute: {
              '@id': 'test:Salute',
              '@type': '@id'
            }
          }
        ],
        type: ['Salute', 'Note'],
        contentMap: {
          en: 'Hello, World!'
        }
      })
      assert.ok(activity.id)
      assert.strictEqual(activity.type, 'Create')
      assert.ok(activity.object)
      assert.ok(activity.object.type.includes('Note'))
      assert.ok(activity.object.type.includes('Salute'))
      assert.ok(activity.object.contentMap)
      assert.strictEqual(activity.object.contentMap.en, 'Hello, World!')
    })

    it('extension type with known activity type is not wrapped', async () => {
      const activity = await doActivity(actor, token, {
        '@context': [
          AS2_CONTEXT,
          {
            test: 'https://evanp.github.io/onepage.pub/test#',
            Think: {
              '@id': 'test:Think',
              '@type': '@id'
            }
          }
        ],
        type: ['Think', 'IntransitiveActivity']
      })
      assert.ok(activity.id)
      assert.ok(activity.type.includes('Think'))
      assert.ok(activity.type.includes('IntransitiveActivity'))
    })

    it('extension type with ducktype properties is not wrapped', async () => {
      const activity = await doActivity(actor, token, {
        '@context': [
          AS2_CONTEXT,
          {
            test: 'https://evanp.github.io/onepage.pub/test#',
            Bake: {
              '@id': 'test:Bake',
              '@type': '@id'
            },
            Cake: {
              '@id': 'test:Cake',
              '@type': '@id'
            }
          }
        ],
        type: 'Bake',
        object: {
          type: 'Cake',
          nameMap: {
            en: 'A chocolate cake'
          }
        }
      })
      assert.ok(activity.id)
      assert.ok(activity.type.includes('Bake'))
      assert.ok(activity.type.includes('Activity'))
    })

    it('extension type without ducktype properties is wrapped', async () => {
      const activity = await doActivity(actor, token, {
        '@context': [
          AS2_CONTEXT,
          {
            test: 'https://evanp.github.io/onepage.pub/test#',
            Cake: {
              '@id': 'test:Cake',
              '@type': '@id'
            }
          }
        ],
        type: 'Cake',
        nameMap: {
          en: 'A chocolate cake'
        }
      })
      assert.ok(activity.id)
      assert.strictEqual(activity.type, 'Create')
      assert.ok(activity.object.type.includes('Cake'))
      assert.ok(activity.object.type.includes('Object'))
    })

    it('absent type without ducktype properties is wrapped', async () => {
      const activity = await doActivity(actor, token, {
        nameMap: {
          en: 'A chocolate cake'
        }
      })
      assert.ok(activity.id)
      assert.strictEqual(activity.type, 'Create')
      assert.strictEqual(activity.object.type, 'Object')
      assert.strictEqual(activity.object.nameMap.en, 'A chocolate cake')
    })

    it('absent type with ducktype properties is not wrapped', async () => {
      const createCollection = await doActivity(actor, token, {
        type: 'Create',
        object: {
          type: 'Collection',
          name: 'My Stuff'
        }
      })
      const collectionId = createCollection.object.id
      const activity = await doActivity(actor, token, {
        target: collectionId
      })
      assert.ok(activity.id)
      assert.strictEqual(activity.type, 'Activity')
    })
  })

  describe('Invitation code', () => {
    const CODE = 'icky-serving-18750'
    let fixture

    before(async () => {
      fixture = await makeLocalApp({ OPP_INVITE_CODE: CODE })
    })

    after(async () => {
      await fixture.close()
    })

    it('registration form has invitation code input', async () => {
      const res = await fixture.request.get('/register')
      const body = res.text
      assert(body.includes('name="invitecode"'))
    })

    it('registration without an invitation code fails', async () => {
      const username = 'testusernocode1'
      const password = 'testpasswordnocode1'
      const res = await fixture.request.post('/register')
        .type('form')
        .send({
          username,
          password,
          confirmation: password
        })
      const body = res.text
      assert.strictEqual(
        res.status,
        400,
        `Bad status code ${res.status}: ${body}`
      )
    })

    it('registration with wrong invitation code fails', async () => {
      const username = 'testuserbadcode1'
      const password = 'testpasswordbadcode1'
      const res = await fixture.request.post('/register')
        .type('form')
        .send({
          username,
          password,
          confirmation: password,
          invitecode: 'bad-code-11111'
        })
      const body = res.text
      assert.strictEqual(
        res.status,
        400,
        `Bad status code ${res.status}: ${body}`
      )
    })

    it('registration with correct invitation code succeeds', async () => {
      const username = 'testusergoodcode1'
      const password = 'testpasswordgoodcode1'
      const res = await fixture.request.post('/register')
        .type('form')
        .send({
          username,
          password,
          confirmation: password,
          invitecode: CODE
        })
      const body = res.text
      assert.strictEqual(
        res.status,
        200,
        `Bad status code ${res.status}: ${body}`
      )
      assert.strictEqual(
        res.headers['content-type'],
        'text/html; charset=utf-8'
      )
      assert(body.includes('Registered'))
      assert(body.includes(username))
      assert(body.match('<span class="token">.+?</span>'))
    })
  })

  describe('Proxy mode', () => {
    let fixture

    before(async () => {
      fixture = await makeLocalApp({ OPP_ORIGIN: 'https://social.example' })
    })

    after(async () => {
      await fixture.close()
    })

    it('responds to HTTP requests', async () => {
      const res = await fixture.request.get('/')
      assert.strictEqual(res.status, 200)
    })

    it('uses origin URLs for server ID', async () => {
      const res = await fixture.request.get('/')
        .set('Accept', 'application/activity+json')
      const json = res.body
      assert.strictEqual(json.id, 'https://social.example/')
    })

    it('can register a user', async () => {
      const username = 'proxyuser1'
      const password = 'proxypassword1'
      const reg = await fixture.request.post('/register')
        .type('form')
        .send({
          username,
          password,
          confirmation: password
        })
      const text = reg.text
      assert.ok(text.match(/<span class="token">(.*?)<\/span>/))
      assert.ok(reg.headers['set-cookie'])
    })

    it('readiness endpoint works', async () => {
      const res = await fixture.request.get('/ready')
      assert.strictEqual(res.status, 200)
    })

    it('liveness endpoint works', async () => {
      const res = await fixture.request.get('/live')
      assert.strictEqual(res.status, 200)
    })
  })

  describe('Version in footer', () => {
    it('version in main page footer', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/`))
        .set('Host', LOCAL_HOST)
      const body = res.text
      assert.match(body, /<span class="version">.+?<\/span>/)
    })

    it('version in registration page footer', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/register`))
        .set('Host', LOCAL_HOST)
      const body = res.text
      assert.match(body, /<span class="version">.+?<\/span>/)
    })

    it('version in login page footer', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/login`))
        .set('Host', LOCAL_HOST)
      const body = res.text
      assert.match(body, /<span class="version">.+?<\/span>/)
    })
  })

  describe('Upload files', () => {
    let actor = null
    let token = null
    let implicitCreate = null
    let explicitCreate = null
    let token2 = null

    before(async () => {
      [actor, token] = await registerActor();
      [, token2] = await registerActor()
    })

    it('has an uploadMedia endpoint', async () => {
      assert.ok(actor.endpoints.uploadMedia)
    })

    it('can upload a file with implicit Create', async () => {
      const jsonPayload = JSON.stringify({
        to: [actor.followers],
        type: 'Image',
        name: 'test.png',
        summaryMap: { en: 'An image with the word "test"' }
      })
      const res = await request.post(localPath(actor.endpoints.uploadMedia))
        .set('Authorization', `Bearer ${token}`)
        .attach('object', Buffer.from(jsonPayload), {
          filename: 'object.json',
          contentType: 'application/activity+json'
        })
        .attach('file', 'test.png')
      assert.ok(
        res.status >= 200 && res.status < 300,
        `Bad status ${res.status}: ${res.text}`
      )
      implicitCreate = res.headers.location
      assert.ok(implicitCreate)
    })

    it('can upload a file with explicit Create', async () => {
      const jsonPayload = JSON.stringify({
        type: 'Create',
        to: [actor.followers],
        object: {
          type: 'Image',
          name: 'test.png',
          summaryMap: { en: 'An image with the word "test"' }
        }
      })
      const res = await request.post(localPath(actor.endpoints.uploadMedia))
        .set('Authorization', `Bearer ${token}`)
        .attach('object', Buffer.from(jsonPayload), {
          filename: 'object.json',
          contentType: 'application/activity+json'
        })
        .attach('file', 'test.png')
      assert.ok(
        res.status >= 200 && res.status < 300,
        `Bad status ${res.status}: ${res.text}`
      )
      explicitCreate = res.headers.location
      assert.ok(explicitCreate)
    })

    it('can find the implicit Create in the outbox', async () => {
      assert.ok(implicitCreate)
      assert.ok(await isInStream(actor.outbox, implicitCreate, token))
    })

    it('can find the explicit Create in the outbox', async () => {
      assert.ok(explicitCreate)
      assert.ok(await isInStream(actor.outbox, explicitCreate, token))
    })

    it('can get the implicitly created file', async () => {
      assert.ok(implicitCreate)
      const act = await getObject(implicitCreate, token)
      assert.strictEqual(typeof act.object.url, 'object')
      assert.strictEqual(typeof act.object.url.href, 'string')
      const res = await request.get(localPath(act.object.url.href))
        .set('Authorization', `Bearer ${token}`)
      assert.ok(
        res.status >= 200 && res.status < 300,
        `Bad status ${res.status}`
      )
      assert.ok(Buffer.isBuffer(res.body))
      assert.ok(res.body.byteLength > 0)
    })

    it('can get the explicitly created file', async () => {
      assert.ok(explicitCreate)
      const act = await getObject(explicitCreate, token)
      assert.strictEqual(typeof act.object.url, 'object')
      assert.strictEqual(typeof act.object.url.href, 'string')
      const res = await request.get(localPath(act.object.url.href))
        .set('Authorization', `Bearer ${token}`)
      assert.ok(
        res.status >= 200 && res.status < 300,
        `Bad status ${res.status}`
      )
      assert.ok(Buffer.isBuffer(res.body))
      assert.ok(res.body.byteLength > 0)
    })

    it("can't get the file without a token", async () => {
      assert.ok(implicitCreate)
      const act = await getObject(implicitCreate, token)
      assert.strictEqual(typeof act.object.url, 'object')
      assert.strictEqual(typeof act.object.url.href, 'string')
      const res = await request.get(localPath(act.object.url.href))
      assert.strictEqual(res.status, 401)
    })

    it("can't get the file with an unauthorized token", async () => {
      assert.ok(implicitCreate)
      const act = await getObject(implicitCreate, token)
      assert.strictEqual(typeof act.object.url, 'object')
      assert.strictEqual(typeof act.object.url.href, 'string')
      const res = await request.get(localPath(act.object.url.href))
        .set('Authorization', `Bearer ${token2}`)
      assert.strictEqual(res.status, 403)
    })
  })

  describe('Create a collection', () => {
    let actor = null
    let token = null
    let note1 = null
    let note2 = null
    let withItems = null
    let noItems = null

    before(async () => {
      [actor, token] = await registerActor()
      const createNote = await doActivity(actor, token, {
        type: 'Create',
        to: [PUBLIC],
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello, World!'
          }
        }
      })
      note1 = createNote.object
      const createNote2 = await doActivity(actor, token, {
        type: 'Create',
        to: [PUBLIC],
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello, World, again!'
          }
        }
      })
      note2 = createNote2.object
      withItems = (
        await doActivity(actor, token, {
          type: 'Create',
          to: [PUBLIC],
          object: {
            type: 'Collection',
            items: [note1.id]
          }
        })
      ).object
      noItems = (
        await doActivity(actor, token, {
          type: 'Create',
          to: [PUBLIC],
          object: {
            type: 'Collection'
          }
        })
      ).object
    })

    it('can get a collection with items', async () => {
      const collection = await getObject(withItems.id, token)
      assert.ok(collection.items)
      assert.strictEqual(collection.items.length, 1)
      assert.strictEqual(collection.items[0].id, note1.id)
    })

    it('can get a collection without items', async () => {
      const collection = await getObject(noItems.id, token)
      assert.ok(collection)
      assert.ok(collection.first)
      const collectionPage = await getObject(collection.first.id, token)
      assert.ok(collectionPage)
      assert.ok(collectionPage.items)
      assert.strictEqual(collectionPage.items.length, 0)
    })

    it('can add an item to an initialized collection', async () => {
      await doActivity(actor, token, {
        type: 'Add',
        object: note2.id,
        target: withItems.id
      })
      assert.ok(await isInStream(withItems, note2, token))
    })

    it('can remove an item from an initialized collection', async () => {
      await doActivity(actor, token, {
        type: 'Remove',
        object: note2.id,
        target: withItems.id
      })
      assert.ok(!(await isInStream(withItems, note2, token)))
    })

    it('can add an item to an uninitialized collection', async () => {
      await doActivity(actor, token, {
        type: 'Add',
        object: note2.id,
        target: noItems.id
      })
      assert.ok(await isInStream(noItems, note2, token))
    })

    it('can remove an item from an uninitialized collection', async () => {
      await doActivity(actor, token, {
        type: 'Remove',
        object: note2.id,
        target: noItems.id
      })
      assert.ok(!(await isInStream(noItems, note2, token)))
    })
  })

  describe('Inbox overflow', () => {
    let actor1 = null
    let token1 = null
    let actor2 = null
    let token2 = null
    let firstAct = null
    let lastAct = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [actor2, token2] = await registerActor()
      firstAct = await doActivity(actor2, token2, {
        to: [actor1.id],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: `Hello, ${actor1.name}! first`
          }
        }
      })
      await settle()
      for (let i = 0; i < 23; i++) {
        await doActivity(actor2, token2, {
          to: [actor1.id],
          type: 'Create',
          object: {
            type: 'Note',
            contentMap: {
              en: `Hello, ${actor1.name}! ${i}`
            }
          }
        })
      }
      await settle()
      lastAct = await doActivity(actor2, token2, {
        to: [actor1.id],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: `Hello, ${actor1.name}! last`
          }
        }
      })
      await settle()
    })
    it('actor has items in the inbox', async () => {
      const inbox = await getObject(actor1.inbox, token1)
      assert.strictEqual(inbox.totalItems, 25)
    })
    it('first page in the inbox has members', async () => {
      const inbox = await getObject(actor1.inbox, token1)
      const firstPage = await getObject(inbox.first.id, token1)
      assert.ok(firstPage.orderedItems)
      assert.strictEqual(firstPage.orderedItems.length, 5)
    })
    it('last page in the inbox has members', async () => {
      const inbox = await getObject(actor1.inbox, token1)
      const lastPage = await getObject(inbox.last.id, token1)
      assert.ok(lastPage.orderedItems)
      assert.strictEqual(lastPage.orderedItems.length, 20)
      assert.strictEqual(lastPage.orderedItems[19].id, firstAct.id)
    })
    it('first activity is in the inbox', async () => {
      assert.ok(await isInStream(actor1.inbox, firstAct, token1))
    })
    it('last activity is in the inbox', async () => {
      assert.ok(await isInStream(actor1.inbox, lastAct, token1))
    })
  })

  describe('Create copies addressees to object', () => {
    let actor1 = null
    let token1 = null
    let note = null

    before(async () => {
      [actor1, token1] = await registerActor()
      const create = await doActivity(actor1, token1, {
        to: [PUBLIC],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'Hello, World!'
          }
        }
      })
      note = create.object
      await settle()
    })

    it('note has addressees', async () => {
      assert.ok(note.to)
      assert.strictEqual(note.to.length, 1)
      assert.strictEqual(idOf(note.to[0]), PUBLIC)
    })

    it('retrieved has addressees', async () => {
      const retrieved = await getObject(note.id, token1)
      assert.ok(retrieved.to)
      assert.strictEqual(retrieved.to.length, 1)
      assert.strictEqual(idOf(retrieved.to[0]), PUBLIC)
    })
  })

  describe('Create copies addressees from object', () => {
    let actor1 = null
    let token1 = null
    let create = null

    before(async () => {
      [actor1, token1] = await registerActor()
      create = await doActivity(actor1, token1, {
        type: 'Create',
        object: {
          to: [PUBLIC],
          type: 'Note',
          contentMap: {
            en: 'Hello, World!'
          }
        }
      })
      await settle()
    })

    it('create has addressees', async () => {
      assert.ok(create.to)
      assert.strictEqual(create.to.length, 1)
      assert.strictEqual(idOf(create.to[0]), PUBLIC)
    })

    it('retrieved has addressees', async () => {
      const retrieved = await getObject(create.id, token1)
      assert.ok(retrieved.to)
      assert.strictEqual(retrieved.to.length, 1)
      assert.strictEqual(idOf(retrieved.to[0]), PUBLIC)
    })
  })

  describe('Root object public key', () => {
    it('Root object has a valid key', async () => {
      const id = `${LOCAL_ORIGIN}/`
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/`))
        .set('Host', LOCAL_HOST)
        .set({
          Accept:
            'application/activity+json,application/ld+json,application/json'
        })
      const obj = res.body
      assert(res.ok)
      assert(obj.publicKey)
      assert.strictEqual(typeof obj.publicKey, 'object')
      assert.strictEqual(typeof obj.publicKey.id, 'string')
      assert.strictEqual(typeof obj.publicKey.type, 'string')
      assert.strictEqual(obj.publicKey.type, 'CryptographicKey')
      assert.strictEqual(typeof obj.publicKey.owner, 'string')
      assert.strictEqual(obj.publicKey.owner, id)
      assert.strictEqual(typeof obj.publicKey.publicKeyPem, 'string')
      assert.match(obj.publicKey.publicKeyPem, /^-----BEGIN PUBLIC KEY-----/)
    })
    it('Root object key can be retrieved', async () => {
      const id = `${LOCAL_ORIGIN}/`
      const res = await request.get(localPath(id))
        .set('Host', LOCAL_HOST)
        .set({
          Accept:
            'application/activity+json,application/ld+json,application/json'
        })
      assert(res.ok)
      const obj = res.body
      assert(obj.publicKey)
      assert(obj.publicKey.id)
      const keyId = obj.publicKey.id
      const keyRes = await request.get(localPath(keyId))
        .set('Host', LOCAL_HOST)
        .set({
          Accept:
            'application/activity+json,application/ld+json,application/json'
        })
      assert(keyRes.ok)
      const keyObj = keyRes.body
      assert.strictEqual(typeof keyObj, 'object')
      assert.strictEqual(typeof keyObj.id, 'string')
      assert.strictEqual(keyObj.id, keyId)
      assert.strictEqual(typeof keyObj.type, 'string')
      assert.strictEqual(keyObj.type, 'CryptographicKey')
      assert.strictEqual(typeof keyObj.owner, 'string')
      assert.strictEqual(keyObj.owner, id)
      assert.strictEqual(typeof keyObj.publicKeyPem, 'string')
      assert.match(keyObj.publicKeyPem, /^-----BEGIN PUBLIC KEY-----/)
    })
  })

  describe('Actor has webfinger property', () => {
    let actor1 = null
    before(async () => {
      [actor1] = await registerActor()
    })
    it('Actor has webfinger property', async () => {
      const obj = await getObject(actor1.id)
      assert.strictEqual(typeof obj, 'object')
      assert('@context' in obj)
      assert(Array.isArray(obj['@context']))
      assert(
        obj['@context'].includes(
          'https://purl.archive.org/socialweb/webfinger'
        )
      )
      assert('webfinger' in obj)
      assert.strictEqual(typeof obj.webfinger, 'string')
      assert.strictEqual(
        obj.webfinger,
        `${actor1.preferredUsername}@${LOCAL_HOST}`
      )
    })
  })

  describe('Actor has miscellany context', () => {
    let actor1 = null
    before(async () => {
      [actor1] = await registerActor()
    })
    it('Actor has miscellany context', async () => {
      const obj = await getObject(actor1.id)
      assert.strictEqual(typeof obj, 'object')
      assert('@context' in obj)
      assert(Array.isArray(obj['@context']))
      assert(
        obj['@context'].includes(
          'https://purl.archive.org/socialweb/miscellany'
        )
      )
    })
  })

  describe('Actor has CORS headers', () => {
    let actor1 = null
    before(async () => {
      [actor1] = await registerActor()
    })
    it('Actor has CORS headers', async () => {
      const headers = {
        accept: 'application/activity+json'
      }
      const res = await request.get(localPath(actor1.id))
        .set('Host', LOCAL_HOST)
        .set(headers)
      assert.strictEqual(200, res.status)
      assert.strictEqual(res.headers['access-control-allow-origin'], '*')
    })
  })

  describe('@context is first property', () => {
    let actor1 = null
    before(async () => {
      [actor1] = await registerActor()
    })
    it('@context is first property', async () => {
      const headers = {
        accept: 'application/activity+json'
      }
      const res = await request.get(localPath(actor1.id))
        .set('Host', LOCAL_HOST)
        .set(headers)
      assert.strictEqual(200, res.status)
      const output = res.text
      assert.match(output, /^{\s*"@context":/)
    })
  })

  describe('User collections have correct addressees', () => {
    let actor1 = null
    let token1 = null
    let token2 = null
    let outbox = null
    before(async () => {
      [actor1, token1] = await registerActor();
      [, token2] = await registerActor()
      for (let i = 0; i < 23; i++) {
        await doActivity(actor1, token1, {
          to: [PUBLIC],
          type: 'Create',
          object: {
            type: 'Note',
            contentMap: {
              en: `Hello, World! (iteration ${i})`
            }
          }
        })
      }
      await settle()
    })
    it('Collection has correct addressees', async () => {
      outbox = await getObject(actor1.outbox, token1)
      assert.strictEqual(outbox.to.length, 1)
      assert.strictEqual(idOf(outbox.to[0]), PUBLIC)
    })
    it('First collection page has correct addressees', async () => {
      const firstPage = await getObject(outbox.first.id, token1)
      assert.strictEqual(firstPage.to.length, 1)
      assert.strictEqual(idOf(firstPage.to[0]), PUBLIC)
    })
    it('Last collection page has correct addressees', async () => {
      const firstPage = await getObject(outbox.last.id, token1)
      assert.strictEqual(firstPage.to.length, 1)
      assert.strictEqual(idOf(firstPage.to[0]), PUBLIC)
    })
    it('Other actor can get outbox', async () => {
      const outbox = await getObject(actor1.outbox, token2)
      assert.strictEqual(outbox.totalItems, 23)
    })
    it('Other actor can get first outbox page', async () => {
      const outbox = await getObject(actor1.outbox, token2)
      const firstPage = await getObject(outbox.first.id, token2)
      assert.ok(firstPage)
    })
    it('Other actor can get last outbox page', async () => {
      const outbox = await getObject(actor1.outbox, token2)
      const lastPage = await getObject(outbox.last.id, token2)
      assert.ok(lastPage)
    })
    it('Unauthenticated user can get outbox', async () => {
      const outbox = await getObject(actor1.outbox)
      assert.strictEqual(outbox.totalItems, 23)
    })
    it('Unauthenticated user can get first outbox page', async () => {
      const outbox = await getObject(actor1.outbox)
      const firstPage = await getObject(outbox.first.id)
      assert.ok(firstPage)
    })
    it('Unauthenticated user can get last outbox page', async () => {
      const outbox = await getObject(actor1.outbox)
      const lastPage = await getObject(outbox.last.id)
      assert.ok(lastPage)
    })
  })

  describe('CORS headers for HEAD', async () => {
    let actor1 = null
    before(async () => {
      [actor1] = await registerActor()
      await settle()
    })
    it('HEAD request has liberal CORS headers', async () => {
      const res = await request.head(localPath(actor1.id))
        .set('Host', LOCAL_HOST)
      assert.ok(res.ok)
      assert.strictEqual(res.status, 200)
      assert.ok(res.headers['access-control-allow-origin'])
      assert.strictEqual(res.headers['access-control-allow-origin'], '*')
    })
  })

  describe('Webfinger for server', async () => {
    it('handles Webfinger requests for the server', async () => {
      const wf = `acct:${LOCAL_HOST}@${LOCAL_HOST}`
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/.well-known/webfinger?resource=${wf}`))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      assert.strictEqual(
        res.headers['content-type'],
        'application/jrd+json; charset=utf-8'
      )
      const obj = res.body
      assert.strictEqual(obj.subject, wf)
      assert.strictEqual(obj.links[0].rel, 'self')
      assert.strictEqual(obj.links[0].type, 'application/activity+json')
      assert.strictEqual(obj.links[0].href, `${LOCAL_ORIGIN}/`)
    })
  })

  describe('Webfinger for actor ids', () => {
    let actor = null
    before(async () => {
      [actor] = await registerActor()
    })
    it('can get information about a user', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/.well-known/webfinger?resource=${actor.id}`))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      assert.strictEqual(
        res.headers['content-type'],
        'application/jrd+json; charset=utf-8'
      )
      const obj = res.body
      assert.strictEqual(
        obj.subject,
        `acct:${actor.preferredUsername}@${LOCAL_HOST}`
      )
      assert.strictEqual(obj.links[0].rel, 'self')
      assert.strictEqual(obj.links[0].type, 'application/activity+json')
      assert(
        obj.links[0].href = actor.id
      )
    })
  })

  describe('Cache bad fetches', async () => {
    let actor1
    let token1
    const badId = `https://localhost:${BAD_PORT}/object/znpNn5glv8_x8gCQ1iRXq`
    const fetchBadId = () => request.post(localPath(actor1.endpoints.proxyUrl))
      .type('form')
      .set('Authorization', `Bearer ${token1}`)
      .send({ id: badId })

    before(async () => {
      [actor1, token1] = await registerActor()
    })
    it('fails for a bad id', async () => {
      await fetchBadId().expect(404)
    })
    it('fails again for the same id', async () => {
      await fetchBadId().expect(404)
    })
  })

  describe('Problem details for errors', async () => {
    it('returns problem details for a missing route', async () => {
      const url = `${LOCAL_ORIGIN}/foo/bar/baz`
      const res = await request.get(localPath(url))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 404)
      const contentType = res.headers['content-type'].split(';')[0].trim()
      assert.strictEqual(contentType, 'application/problem+json')
      const body = res.body
      assert.ok(body)
      assert.strictEqual(typeof body, 'object')
      assert.notEqual(body, null)
      assert.strictEqual(body.type, 'about:blank')
      assert.strictEqual(body.title, 'Not Found')
      assert.strictEqual(body.status, 404)
      assert.ok(body.detail)
      assert.ok(!body.instance)
    })
    it('returns problem details for a failed object lookup', async () => {
      const url = `${LOCAL_ORIGIN}/note/doesnotexist`
      const res = await request.get(localPath(url))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 404)
      const contentType = res.headers['content-type'].split(';')[0].trim()
      assert.strictEqual(contentType, 'application/problem+json')
      const body = res.body
      assert.ok(body)
      assert.strictEqual(typeof body, 'object')
      assert.notEqual(body, null)
      assert.strictEqual(body.type, 'about:blank')
      assert.strictEqual(body.title, 'Not Found')
      assert.strictEqual(body.status, 404)
      assert.ok(body.detail)
      assert.ok(!body.instance)
    })
  })

  describe('OAuth discovery endpoint', async () => {
    it('returns an OAuth discovery document', async () => {
      const url = `${LOCAL_ORIGIN}/.well-known/oauth-authorization-server`
      const res = await request.get(localPath(url))
        .set('Host', LOCAL_HOST)
      assert.strictEqual(res.status, 200)
      const contentType = res.headers['content-type'].split(';')[0].trim()
      assert.strictEqual(contentType, 'application/json')
      const body = res.body
      assert.ok(body)
      assert.strictEqual(typeof body, 'object')
      assert.notEqual(body, null)
      assert.strictEqual(body.issuer, `${LOCAL_ORIGIN}`)
      assert.strictEqual(
        body.authorization_endpoint,
        `${LOCAL_ORIGIN}/endpoint/oauth/authorize`
      )
      assert.strictEqual(
        body.token_endpoint,
        `${LOCAL_ORIGIN}/endpoint/oauth/token`
      )
      assert.ok(Array.isArray(body.scopes_supported))
      assert.ok(body.scopes_supported.includes('read'))
      assert.ok(body.scopes_supported.includes('write'))
      assert.ok(Array.isArray(body.response_types_supported))
      assert.ok(body.response_types_supported.includes('code'))
      assert.ok(Array.isArray(body.grant_types_supported))
      assert.ok(body.grant_types_supported.includes('authorization_code'))
      assert.ok(body.grant_types_supported.includes('refresh_token'))
      assert.ok(Array.isArray(body.code_challenge_methods_supported))
      assert.ok(body.code_challenge_methods_supported.includes('S256'))
      assert.ok(Array.isArray(body.token_endpoint_auth_methods_supported))
      assert.ok(body.token_endpoint_auth_methods_supported.includes('none'))
    })
  })

  describe('OAuth client registration endpoint', async () => {
    let clientId = null
    it(
      'has client registration endpoint in OAuth discovery document',
      async () => {
        const url = `${LOCAL_ORIGIN}/.well-known/oauth-authorization-server`
        const res = await request.get(localPath(url))
          .set('Host', LOCAL_HOST)
        assert.strictEqual(res.status, 200)
        const contentType = res.headers['content-type'].split(';')[0].trim()
        assert.strictEqual(contentType, 'application/json')
        const body = res.body
        assert.ok(body)
        assert.strictEqual(typeof body, 'object')
        assert.notEqual(body, null)
        assert.strictEqual(
          body.registration_endpoint,
          `${LOCAL_ORIGIN}/endpoint/oauth/registration`
        )
      }
    )
    it('can register a new OAuth client', async () => {
      const url = `${LOCAL_ORIGIN}/endpoint/oauth/registration`
      const args = {
        redirect_uris: [REDIRECT_URI],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        scope: ['read', 'write'],
        client_name: defaultClient.nameMap.en,
        token_endpoint_auth_method: 'none',
        software_id: SOFTWARE_ID,
        software_version: SOFTWARE_VERSION
      }
      const res = await request.post(localPath(url))
        .set('Host', LOCAL_HOST)
        .set({
          'Content-Type': 'application/json',
          Accept: 'application/json'
        })
        .send(args)
      const bodyText = res.text
      assert.strictEqual(res.status, 201, `Error registering client: ${bodyText}`)
      const contentType = res.headers['content-type'].split(';')[0].trim()
      assert.strictEqual(contentType, 'application/json')
      const body = JSON.parse(bodyText)
      assert.ok(body.client_id)
      assert.doesNotThrow(() => URL.parse(body.client_id))
      clientId = body.client_id
    })
    it('returns an Application ActivityPub id', async () => {
      assert.ok(clientId)
      const res = await request.get(localPath(clientId))
        .set('Host', LOCAL_HOST)
        .set({
          Accept: AS2_MEDIA_TYPE
        })
      assert.strictEqual(res.status, 200)
      const body = res.body
      assert.strictEqual(body.id, clientId)
      assert.strictEqual(body.name, defaultClient.nameMap.en)
      assert.strictEqual(body.redirectURI, REDIRECT_URI)
    })
  })

  describe('ActivityPub universal client ID', async () => {
    let actor = null
    before(async () => {
      [actor] = await registerActor()
    })
    it(
      'has ActivityPub universal client ID flag in OAuth discovery document',
      async () => {
        const url = `${LOCAL_ORIGIN}/.well-known/oauth-authorization-server`
        const res = await request.get(localPath(url))
          .set('Host', LOCAL_HOST)
        assert.strictEqual(res.status, 200)
        const contentType = res.headers['content-type'].split(';')[0].trim()
        assert.strictEqual(contentType, 'application/json')
        const body = res.body
        assert.ok(body)
        assert.strictEqual(typeof body, 'object')
        assert.notEqual(body, null)
        assert.strictEqual(
          body.activitypub_universal_client_id,
          true
        )
      }
    )
    it(
      'has ActivityPub universal client ID flag on actor',
      async () => {
        assert.strictEqual(actor.universalClientID, true)
      }
    )
    it('has the oauth @context on the actor', () => {
      assert(actor['@context'])
      assert(
        actor['@context'].includes(
          'https://purl.archive.org/socialweb/oauth/1.1'
        )
      )
    })
  })

  describe('Local reply to an unfetchable note', () => {
    let actor = null
    let token = null
    let createReply = null

    before(async () => {
      [actor, token] = await registerActor()
    })

    it('can post a reply to an unfetchable note', async () => {
      createReply = await doActivity(actor, token, {
        '@context': AS2_CONTEXT,
        to: [actor.followers],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'A reply to a note that cannot be fetched'
          },
          inReplyTo: `https://localhost:${BAD_PORT}/user/nonexistent/note/2`
        }
      })
      assert.ok(createReply)
      assert.ok(createReply.object)
      assert.ok(createReply.object.id)
    })

    it("appears in the actor's outbox", async () => {
      assert(await isInStream(actor.outbox, createReply, token))
    })
  })

  describe('Local collection page with item addressed to unfetchable remote actor', () => {
    let actor = null
    let token = null
    let note = null
    let collectionPage = null
    const unfetchableActor = `https://localhost:${BAD_PORT}/actor`

    before(async () => {
      [actor, token] = await registerActor()
      actor = await getObject(actor.id, token)
      const createNote = await doActivity(actor, token, {
        '@context': AS2_CONTEXT,
        to: [
          PUBLIC,
          unfetchableActor
        ],
        type: 'Create',
        object: {
          type: 'Note',
          contentMap: {
            en: 'A local note addressed to an unfetchable remote actor'
          }
        }
      })
      note = createNote.object
      collectionPage = await doActivity(actor, token, {
        '@context': AS2_CONTEXT,
        to: PUBLIC,
        type: 'Create',
        object: {
          type: 'OrderedCollectionPage',
          orderedItems: [note.id],
          nameMap: {
            en: 'Collection page with item addressed to unfetchable remote actor'
          }
        }
      })
    })

    it('can get the collection page without failing', async () => {
      const object = await getObject(collectionPage.object.id, token)
      assert.strictEqual(object.id, collectionPage.object.id)
      assert.ok(Array.isArray(object.orderedItems))
      assert.strictEqual(object.orderedItems.length, 1)
      assert.strictEqual(object.orderedItems[0].id, note.id)
    })
  })

  describe('seekItem', () => {
    let actor, token, note, privateActivity, missingItem, customCollection
    let outboxPages

    const seek = async (collection, item, principal = token) => {
      assert.strictEqual(typeof collection.seekItem, 'string')
      const url = new URL(collection.seekItem)
      assert.strictEqual(url.protocol, 'https:')
      url.searchParams.set('item', idOf(item))
      return request.get(localPath(url))
        .set('Host', LOCAL_HOST)
        .set({
          Accept: AS2,
          ...(principal ? { Authorization: `Bearer ${principal}` } : {})
        })
        .redirects(0)
    }

    const assertRedirect = (res, page) => {
      assert.ok([307, 308].includes(res.status), `Expected redirect, got ${res.status}`)
      assert.strictEqual(res.headers.location, idOf(page))
    }

    const assertNotFound = async (res) => {
      assert.strictEqual(res.status, 404)
      assert.match(res.headers['content-type'], /^application\/problem\+json(?:;|$)/)
      assert.strictEqual((res.body).status, 404)
      assert.strictEqual(res.headers.location, undefined)
    }

    const assertDiscovery = (collection) => {
      assert.strictEqual(typeof collection.seekItem, 'string')
      assert.strictEqual(new URL(collection.seekItem).protocol, 'https:')
      const contexts = [].concat(collection['@context'])
      assert.ok(contexts.some((context) =>
        typeof context === 'string' &&
        /^https:\/\/purl\.archive\.org\/socialweb\/seekitem(?:\/1(?:\.0(?:\.0)?)?)?$/.test(context)
      ), 'Expected the seekItem extension context')
    }

    before(async () => {
      [actor, token] = await registerActor()
      note = (await doActivity(actor, token, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        to: PUBLIC,
        object: { type: 'Note', content: 'A note for seekItem tests' }
      })).object
      customCollection = (await doActivity(actor, token, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        to: PUBLIC,
        object: { type: 'Collection', name: 'Seekable collection' }
      })).object
      missingItem = (await doActivity(actor, token, {
        '@context': AS2_CONTEXT,
        type: 'Create',
        to: PUBLIC,
        object: { type: 'Note', content: 'Not a member of the tested collections' }
      })).object
      privateActivity = await doActivity(actor, token, {
        '@context': AS2_CONTEXT,
        type: 'IntransitiveActivity',
        to: idOf(actor.followers)
      })
      for (let i = 0; i < 45; i++) {
        await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'IntransitiveActivity',
          to: PUBLIC
        })
      }
      await settle()
      outboxPages = []
      const outbox = await getObject(idOf(actor.outbox), token)
      for (let ref = outbox.first; ref;) {
        const page = await getObject(idOf(ref), token)
        outboxPages.push(page)
        ref = page.next
      }
      assert.ok(outboxPages.length >= 3, 'Expected at least three outbox pages')
    })

    for (const property of [
      'inbox', 'outbox', 'followers', 'following', 'liked',
      'pendingFollowing', 'pendingFollowers', 'blocked'
    ]) {
      it(`advertises seekItem on the actor's ${property}`, async () => {
        assertDiscovery(await getObject(idOf(actor[property]), token))
      })
    }

    for (const property of ['replies', 'likes', 'shares']) {
      it(`advertises seekItem on a Note's ${property}`, async () => {
        assertDiscovery(await getObject(idOf(note[property]), token))
      })
    }

    for (const position of ['first', 'middle', 'last']) {
      it(`finds an activity on the ${position} outbox page`, async () => {
        const index = position === 'first'
          ? 0
          : position === 'last'
            ? outboxPages.length - 1
            : Math.floor(outboxPages.length / 2)
        const page = outboxPages[index]
        const item = page.orderedItems.find((item) => idOf(item) !== privateActivity.id)
        assert.ok(item, 'Expected a public activity on the page')
        const outbox = await getObject(idOf(actor.outbox), token)
        assertRedirect(await seek(outbox, item), page)
      })
    }

    it('returns 404 for a readable object that is not an outbox member', async () => {
      await getObject(idOf(missingItem), token)
      const outbox = await getObject(idOf(actor.outbox), token)
      await assertNotFound(await seek(outbox, missingItem))
    })

    it('hides membership of an inbox the anonymous principal cannot read', async () => {
      const inbox = await getObject(idOf(actor.inbox), token)
      const page = await getObject(idOf(inbox.first), token)
      const item = page.orderedItems[0]
      assert.ok(item)
      assertRedirect(await seek(inbox, item), page)
      await assertNotFound(await seek(inbox, item, null))
    })

    it('hides a followers-only activity in a public outbox from an anonymous principal', async () => {
      const outbox = await getObject(idOf(actor.outbox), token)
      const page = outboxPages.find((page) =>
        page.orderedItems.some((item) => idOf(item) === privateActivity.id)
      )
      assert.ok(page)
      await getObject(privateActivity.id, token)
      const anonymous = await request.get(localPath(privateActivity.id))
        .set('Host', LOCAL_HOST)
        .set({ Accept: AS2 })
      assert.ok([401, 403, 404].includes(anonymous.status))
      assertRedirect(await seek(outbox, privateActivity), page)
      await assertNotFound(await seek(outbox, privateActivity, null))
    })

    it('advertises seekItem on a user-created Collection', async () => {
      const collection = await getObject(idOf(customCollection), token)
      assert.ok(collection.first)
      assertDiscovery(collection)
    })

    it('finds added items and stops finding a removed item while it remains readable', async () => {
      for (const item of [note, missingItem]) {
        await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'Add',
          to: PUBLIC,
          object: idOf(item),
          target: idOf(customCollection)
        })
      }
      const collection = await getObject(idOf(customCollection), token)
      const page = await getObject(idOf(collection.first), token)
      for (const item of [note, missingItem]) {
        assert.ok(page.items.some((member) => idOf(member) === idOf(item)))
        assertRedirect(await seek(collection, item), page)
      }
      await doActivity(actor, token, {
        '@context': AS2_CONTEXT,
        type: 'Remove',
        to: PUBLIC,
        object: idOf(note),
        target: idOf(customCollection)
      })
      await getObject(idOf(note), token)
      await assertNotFound(await seek(collection, note))
      assertRedirect(await seek(collection, missingItem), page)
    })
  })

  describe('Add Bootstrap', () => {
    let username
    let password
    before(async () => {
      [username, , password] = await registerUser()
    })
    it('bootstrap in registration form', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/register`))
        .set('Host', LOCAL_HOST)
      const body = res.text
      assert.match(
        body,
        /<link rel="stylesheet" href="\/bootstrap\/css\/bootstrap.min.css">/
      )
      assert.match(
        body,
        /<script src="\/bootstrap\/js\/bootstrap.min.js"><\/script>/
      )
      assert.match(body, /<script src="\/popper\/popper.min.js"><\/script>/)
    })
    it('bootstrap in login form', async () => {
      const res = await request.get(localPath(`${LOCAL_ORIGIN}/login`))
        .set('Host', LOCAL_HOST)
      const body = res.text
      assert.match(
        body,
        /<link rel="stylesheet" href="\/bootstrap\/css\/bootstrap.min.css">/
      )
      assert.match(
        body,
        /<script src="\/bootstrap\/js\/bootstrap.min.js"><\/script>/
      )
      assert.match(body, /<script src="\/popper\/popper.min.js"><\/script>/)
    })
    it('bootstrap in registration results', async () => {
      const username = 'testbootstrap'
      const password = 'testbootstrap'
      const res = await request.post(localPath(`${LOCAL_ORIGIN}/register`))
        .set('Host', LOCAL_HOST)
        .set({ 'Content-Type': 'application/x-www-form-urlencoded' })
        .send(querystring.stringify({
          username,
          password,
          confirmation: password
        }))
      const body = res.text
      assert.match(
        body,
        /<link rel="stylesheet" href="\/bootstrap\/css\/bootstrap.min.css">/
      )
      assert.match(
        body,
        /<script src="\/bootstrap\/js\/bootstrap.min.js"><\/script>/
      )
      assert.match(body, /<script src="\/popper\/popper.min.js"><\/script>/)
    })
    it('bootstrap in login results', async () => {
      // NB: registered in previous test
      const res = await request.post(localPath(`${LOCAL_ORIGIN}/login`))
        .set('Host', LOCAL_HOST)
        .set({ 'Content-Type': 'application/x-www-form-urlencoded' })
        .send(querystring.stringify({
          username,
          password
        }))
        .redirects(0)
      const location = res.headers.location
      const cookie = res.headers['set-cookie']
      const res2 = await request.get(localPath(new URL(location, `${LOCAL_ORIGIN}/`)))
        .set('Host', LOCAL_HOST)
        .set({ Cookie: cookie })
      const body2 = res2.text
      assert.match(
        body2,
        /<link rel="stylesheet" href="\/bootstrap\/css\/bootstrap.min.css">/
      )
      assert.match(
        body2,
        /<script src="\/bootstrap\/js\/bootstrap.min.js"><\/script>/
      )
      assert.match(body2, /<script src="\/popper\/popper.min.js"><\/script>/)
    })
  })
  describe('OAuth clients', () => {
    before(() => {
      resetAccess()
      nockSetup('oauth-objects.example')
      nockSetup(CLIENT_SELECTOR.domain)
      registerContext('https://purl.archive.org/socialweb/oauth', {
        '@context': {
          redirectURI: {
            '@id': 'https://purl.archive.org/socialweb/oauth#redirectURI',
            '@type': '@id'
          }
        }
      })
      mockClient(CLIENT_SELECTOR, defaultClient)
    })

    after(async () => {
      try {
        await settle()
      } finally {
        resetAccess()
        nock.cleanAll()
      }
    })

    const mockClient = (selector, client) => {
      override(selector, {
        ...client,
        to: null,
        attributedTo: null,
        replies: null,
        shares: null,
        likes: null,
        thread: null,
        context: null,
        'ostatus:conversation': null
      })
    }

    const getAuthCode = async (actor, cookie, scope = 'read write') => {
      const state = crypto.randomBytes(16).toString('hex')
      const authz = actor.endpoints.oauthAuthorizationEndpoint
      const responseType = 'code'
      const codeVerifier = crypto.randomBytes(32).toString('hex')
      const codeChallenge = base64URLEncode(
        crypto.createHash('sha256').update(codeVerifier).digest()
      )
      const qs = querystring.stringify({
        response_type: responseType,
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope,
        state,
        code_challenge_method: 'S256',
        code_challenge: codeChallenge
      })
      const res = await request.get(`${localPath(authz)}?${qs}`)
        .set('Cookie', cookie)
        .expect(200)
      const csrfMatch = res.text.match(/name="csrf_token" value="(.+?)"/)
      assert.ok(csrfMatch)
      const csrfToken = csrfMatch[1]
      const res2 = await request.post(localPath(authz))
        .type('form')
        .set('Cookie', cookie)
        .send({
          csrf_token: csrfToken,
          client_id: CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          scope,
          state,
          code_challenge: codeChallenge
        })
        .redirects(0)
        .expect(302)
      const location = res2.headers.location
      assert.ok(location)
      const locUrl = new URL(location)
      const redirectUrl = new URL(REDIRECT_URI)
      assert.strictEqual(locUrl.origin, redirectUrl.origin)
      assert.strictEqual(locUrl.pathname, redirectUrl.pathname)
      assert.strictEqual(locUrl.searchParams.get('state'), state)
      const code = locUrl.searchParams.get('code')
      assert.ok(code)
      return [code, codeVerifier]
    }

    const getTokens = async (actor, code, codeVerifier) => {
      const tokUrl = actor.endpoints.oauthTokenEndpoint
      const res = await request.post(localPath(tokUrl))
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code,
          redirect_uri: REDIRECT_URI,
          code_verifier: codeVerifier,
          client_id: CLIENT_ID
        })
        .expect(200)
      assert.ok(res.body.access_token)
      assert.ok(res.body.refresh_token)
      return [res.body.access_token, res.body.refresh_token]
    }

    const getAccessToken = async (actor, cookie, scope = 'read write') => {
      const [code, codeVerifier] = await getAuthCode(actor, cookie, scope)
      const [accessToken] = await getTokens(actor, code, codeVerifier)
      return accessToken
    }

    const mockPrivateNote = (actor, name) => {
      const domain = 'oauth-objects.example'
      const username = name.replaceAll('-', '')
      const selector = { username, type: 'Note', num: 1, domain }
      const note = {
        id: nockFormat(selector),
        type: 'Note',
        attributedTo: nockFormat({ username, domain }),
        to: [actor.id],
        contentMap: { en: 'Hello, world!' }
      }
      override(selector, note)
      mapActor(idOf(actor.publicKey), actor.id)
      allow(selector, actor.id)
      return note
    }

    describe('OAuth authorization endpoint', () => {
      let actor = null
      let cookie = null
      let code = null
      let csrfToken = null
      let accessToken = null
      let refreshToken = null
      let accessToken2 = null
      const scope = 'read write'
      const state = 'teststate'
      const codeVerifier = base64URLEncode(crypto.randomBytes(32))
      const hash = crypto.createHash('sha256').update(codeVerifier).digest()
      const codeChallenge = base64URLEncode(hash)

      before(async () => {
        [actor, , cookie] = await registerActor()
      })

      it('can get authorization form', async () => {
        const authz = actor.endpoints.oauthAuthorizationEndpoint
        const responseType = 'code'
        const qs = querystring.stringify({
          response_type: responseType,
          client_id: CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          scope,
          state,
          code_challenge_method: 'S256',
          code_challenge: codeChallenge
        })
        const res = await request.get(`${localPath(authz)}?${qs}`)
          .set('Cookie', cookie)
        const body = res.text
        assert.strictEqual(res.status, 200)
        assert(body.includes('<form'))
        assert(body.includes('submit'))
        csrfToken = body.match(/name="csrf_token" value="(.+?)"/)[1]
      })

      it('can get authorization code', async () => {
        const authz = actor.endpoints.oauthAuthorizationEndpoint
        const res2 = await request.post(localPath(authz))
          .type('form')
          .set('Cookie', cookie)
          .send({
            csrf_token: csrfToken,
            client_id: CLIENT_ID,
            redirect_uri: REDIRECT_URI,
            scope,
            state,
            code_challenge: codeChallenge
          })
          .redirects(0)
        const body2 = res2.text
        assert.strictEqual(
          res2.status,
          302,
          `Bad status code ${res2.status}: ${body2}`
        )
        assert.ok(res2.headers.location)
        const location = res2.headers.location
        assert.strictEqual(
          location.substring(0, REDIRECT_URI.length),
          REDIRECT_URI
        )
        const locUrl = new URL(location)
        code = locUrl.searchParams.get('code')
        assert.ok(code)
        const state2 = locUrl.searchParams.get('state')
        assert.strictEqual(state2, state)
      })

      it('can get access code', async () => {
        const tokUrl = actor.endpoints.oauthTokenEndpoint
        const res3 = await request.post(localPath(tokUrl))
          .type('form')
          .send({
            grant_type: 'authorization_code',
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: codeVerifier,
            client_id: CLIENT_ID
          })
        const body3 = res3.body
        assert.strictEqual(
          res3.status,
          200,
          `Bad status code ${res3.status}: ${body3}`
        )
        assert.strictEqual(
          res3.headers['content-type'],
          'application/json; charset=utf-8'
        )
        accessToken = body3.access_token
        assert.ok(accessToken)
        assert.strictEqual(body3.token_type, 'Bearer')
        assert.ok(body3.scope)
        assert.ok(body3.expires_in)
        refreshToken = body3.refresh_token
        assert.ok(refreshToken)
      })

      it('can use the access token to read', async () => {
        const res = await request.get(localPath(actor.inbox))
          .set('Authorization', `Bearer ${accessToken}`)
        const body = res.body
        assert.strictEqual(
          res.status,
          200,
          `Bad status code ${res.status}: ${body}`
        )
      })

      it('can use the access token to write', async () => {
        const res = await request.post(localPath(actor.outbox))
          .set('Content-Type', AS2)
          .set('Authorization', `Bearer ${accessToken}`)
          .send({
            '@context': AS2_CONTEXT,
            type: 'IntransitiveActivity'
          })
        const body = res.body
        assert.strictEqual(
          res.status,
          201,
          `Bad status code ${res.status}: ${body}`
        )
      })

      it('can get access code with refresh token', async () => {
        const tokUrl = actor.endpoints.oauthTokenEndpoint
        const res = await request.post(localPath(tokUrl))
          .type('form')
          .send({
            grant_type: 'refresh_token',
            refresh_token: refreshToken,
            scope
          })
        const body = res.body
        assert.strictEqual(
          res.headers['content-type'],
          'application/json; charset=utf-8'
        )
        accessToken2 = body.access_token
        assert.ok(accessToken2)
        assert.strictEqual(body.token_type, 'Bearer')
        assert.ok(body.scope)
        assert.ok(body.expires_in)
      })

      it('can use the refreshed access token to read', async () => {
        const res = await request.get(localPath(actor.inbox))
          .set('Authorization', `Bearer ${accessToken2}`)
        const body = res.body
        assert.strictEqual(
          res.status,
          200,
          `Bad status code ${res.status}: ${body}`
        )
      })

      it('can use the refreshed access token to write', async () => {
        const res = await request.post(localPath(actor.outbox))
          .set('Content-Type', AS2)
          .set('Authorization', `Bearer ${accessToken2}`)
          .send({
            '@context': AS2_CONTEXT,
            type: 'IntransitiveActivity'
          })
        const body = res.body
        assert.strictEqual(
          res.status,
          201,
          `Bad status code ${res.status}: ${body}`
        )
      })
    })

    describe('OAuth 2.0 read-only scope', () => {
      let actor = null
      let cookie = null
      let token = null
      let note = null
      before(async () => {
        [actor, , cookie] = await registerActor()
        note = mockPrivateNote(actor, 'read-only')
      })
      it('can get read-only access code', async () => {
        token = await getAccessToken(actor, cookie, 'read')
        assert.ok(token)
      })
      it('can use the read-only access token to read local', async () => {
        const pendingFollowers = await getObject(
          actor.pendingFollowers.id,
          token
        )
        assert.strictEqual(pendingFollowers.totalItems, 0)
      })
      it('can use the read-only access token to read remote', async () => {
        assert.strictEqual(getRequestHeaders(note.id), undefined)
        const remoteNote = await getProxy(note.id, actor, token)
        assert.ok(remoteNote)
        assert.strictEqual(remoteNote.contentMap?.en, 'Hello, world!')
        assert.strictEqual(remoteNote.id, note.id)
        assert.ok(getRequestHeaders(note.id))
      })
      it('cannot use the read-only access token to write', async () => {
        const status = await failActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'IntransitiveActivity'
        })
        assert.strictEqual(status, 403)
      })
    })

    describe('OAuth 2.0 write-only scope', () => {
      let actor = null
      let cookie = null
      let token = null
      let note = null
      before(async () => {
        [actor, , cookie] = await registerActor()
        note = mockPrivateNote(actor, 'write-only')
      })
      it('can get write-only access code', async () => {
        token = await getAccessToken(actor, cookie, 'write')
        assert.ok(token)
      })
      it('can use the write-only access token to write', async () => {
        const activity = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'IntransitiveActivity'
        })
        assert.ok(activity)
      })
      it('cannot use the write-only access token to read local', async () => {
        const res = await request.get(localPath(actor.pendingFollowers.id))
          .set('Authorization', `Bearer ${token}`)
        assert.strictEqual(res.status, 403)
      })
      it('cannot use the write-only access token to read remote', async () => {
        const res = await request.post(localPath(actor.endpoints.proxyUrl))
          .type('form')
          .set('Authorization', `Bearer ${token}`)
          .send({ id: note.id })
        assert.strictEqual(res.status, 401)
        assert.strictEqual(getRequestHeaders(note.id), undefined)
      })
    })

    describe('Cannot use authorization code as access token', () => {
      let actor = null
      let code = null
      let note = null
      before(async () => {
        let cookie = null;
        [actor, , cookie] = await registerActor();
        [code] = await getAuthCode(actor, cookie)
        assert.strictEqual(typeof code, 'string')
        assert.ok(code)
        note = mockPrivateNote(actor, 'authorization-code')
      })
      it('cannot use the authorization code to read', async () => {
        const res = await request.get(localPath(actor.pendingFollowers.id))
          .set('Authorization', `Bearer ${code}`)
        assert.strictEqual(res.status, 401)
        const authHeader = res.headers['www-authenticate']
        assert.ok(authHeader)
        const auth = parseAuthenticateHeader(authHeader)
        assert.strictEqual(auth.error, 'invalid_token')
        assert.ok(auth.error_description)
      })
      it('cannot use the authorization code to write', async () => {
        const status = await failActivity(actor, code, {
          '@context': AS2_CONTEXT,
          type: 'IntransitiveActivity'
        })
        assert.strictEqual(status, 401)
      })
      it('cannot use the authorization code to read through proxy', async () => {
        const res = await request.post(localPath(actor.endpoints.proxyUrl))
          .type('form')
          .set('Authorization', `Bearer ${code}`)
          .send({ id: note.id })
        assert.strictEqual(res.status, 401)
        const authHeader = res.headers['www-authenticate']
        assert.ok(authHeader)
        const auth = parseAuthenticateHeader(authHeader)
        assert.strictEqual(auth.error, 'invalid_token')
        assert.ok(auth.error_description)
        assert.strictEqual(getRequestHeaders(note.id), undefined)
      })
    })

    describe('Cannot use refresh token as access token', () => {
      let actor = null
      let refreshToken = null
      let note = null
      before(async () => {
        let cookie = null;
        [actor, , cookie] = await registerActor()
        const [code, codeVerifier] = await getAuthCode(actor, cookie);
        [, refreshToken] = await getTokens(actor, code, codeVerifier)
        assert.strictEqual(typeof refreshToken, 'string')
        assert.ok(refreshToken)
        note = mockPrivateNote(actor, 'refresh-token')
      })
      it('cannot use the refresh token to read', async () => {
        const res = await request.get(localPath(actor.pendingFollowers.id))
          .set('Authorization', `Bearer ${refreshToken}`)
        assert.strictEqual(res.status, 401)
        const authHeader = res.headers['www-authenticate']
        assert.ok(authHeader)
        const auth = parseAuthenticateHeader(authHeader)
        assert.strictEqual(auth.error, 'invalid_token')
        assert.ok(auth.error_description)
      })
      it('cannot use the authorization code to write', async () => {
        const status = await failActivity(actor, refreshToken, {
          '@context': AS2_CONTEXT,
          type: 'IntransitiveActivity'
        })
        assert.strictEqual(status, 401)
      })
      it('cannot use the authorization code to read through proxy', async () => {
        const res = await request.post(localPath(actor.endpoints.proxyUrl))
          .type('form')
          .set('Authorization', `Bearer ${refreshToken}`)
          .send({ id: note.id })
        assert.strictEqual(res.status, 401)
        const authHeader = res.headers['www-authenticate']
        assert.ok(authHeader)
        const auth = parseAuthenticateHeader(authHeader)
        assert.strictEqual(auth.error, 'invalid_token')
        assert.ok(auth.error_description)
        assert.strictEqual(getRequestHeaders(note.id), undefined)
      })
    })

    describe('Add Bootstrap authorization form', () => {
      let actor
      let cookie
      before(async () => {
        [actor, , cookie] = await registerActor()
      })
      it('bootstrap in authorization form', async () => {
        const state = crypto.randomBytes(16).toString('hex')
        const authz = actor.endpoints.oauthAuthorizationEndpoint
        const responseType = 'code'
        const scope = 'read write'
        const codeVerifier = crypto.randomBytes(32).toString('hex')
        const codeChallenge = base64URLEncode(
          crypto.createHash('sha256').update(codeVerifier).digest()
        )
        const qs = querystring.stringify({
          response_type: responseType,
          client_id: CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          scope,
          state,
          code_challenge_method: 'S256',
          code_challenge: codeChallenge
        })
        const res = await request.get(`${localPath(authz)}?${qs}`)
          .set('Cookie', cookie)
        const body = res.text
        assert.match(
          body,
          /<link rel="stylesheet" href="\/bootstrap\/css\/bootstrap.min.css">/
        )
        assert.match(
          body,
          /<script src="\/bootstrap\/js\/bootstrap.min.js"><\/script>/
        )
        assert.match(body, /<script src="\/popper\/popper.min.js"><\/script>/)
      })
    })

    describe('Validate OAuth client ID', () => {
      let actor = null
      let authz = null
      let cookie = null
      const responseType = 'code'
      const scope = 'read write'
      const state = 'teststate'
      const codeVerifier = base64URLEncode(crypto.randomBytes(32))
      const hash = crypto.createHash('sha256').update(codeVerifier).digest()
      const codeChallenge = base64URLEncode(hash)
      const nonAS2ClientId = 'https://non-as2-client.example/client'
      const mismatchClientSelector = { username: 'client', type: 'Application', num: 1, domain: 'mismatched-client.example' }
      const mismatchUriClientId = nockFormat(mismatchClientSelector)
      const missingClientSelector = { username: 'client', domain: 'dne.example' }
      const missingClientId = nockFormat(missingClientSelector)

      before(async () => {
        [actor, , cookie] = await registerActor()
        authz = actor.endpoints.oauthAuthorizationEndpoint
        const nonAS2Client =
          'name: foo\n' +
          'type: bar\n' +
          'redirectURI: https://notimportant.example/callback'
        nock('https://non-as2-client.example')
          .persist()
          .get('/client')
          .reply(200, nonAS2Client, { 'Content-Type': 'application/yaml' })
        const mismatchUriClient = {
          ...defaultClient,
          id: mismatchUriClientId,
          redirectURI: 'https://mismatch.example/callback'
        }
        nockSetup(mismatchClientSelector.domain)
        mockClient(mismatchClientSelector, mismatchUriClient)
        nockSetup(missingClientSelector.domain)
        setActorStatus(missingClientSelector.username, 404, missingClientSelector.domain)
      })
      after(() => {
        clearActorStatus(missingClientSelector.username, missingClientSelector.domain)
      })
      it('refuses client ID that is not an HTTPS URL', async () => {
        const responseType = 'code'
        const qs = querystring.stringify({
          response_type: responseType,
          client_id: 'urn:uuid:C792DF04-9B6D-4545-BC9D-9F35FECA2B58',
          redirect_uri: REDIRECT_URI,
          scope,
          state,
          code_challenge_method: 'S256',
          code_challenge: codeChallenge
        })
        const res = await request.get(localPath(`${authz}?${qs}`))
          .set('Cookie', cookie)
        assert.ok(
          res.status >= 400 && res.status < 500,
          `Bad status code ${res.status}`
        )
      })
      it('refuses client ID that does not exist', async () => {
        const remoteResponse = await fetch(missingClientId)
        assert.strictEqual(remoteResponse.status, 404)
        const qs = querystring.stringify({
          response_type: responseType,
          client_id: missingClientId,
          redirect_uri: REDIRECT_URI,
          scope,
          state,
          code_challenge_method: 'S256',
          code_challenge: codeChallenge
        })
        const res = await request.get(localPath(`${authz}?${qs}`))
          .set('Cookie', cookie)
        assert.ok(
          res.status >= 400 && res.status < 500,
          `Bad status code ${res.status}`
        )
      })
      it('refuses client ID that does not return an AS2 object', async () => {
        const qs = querystring.stringify({
          response_type: responseType,
          client_id: nonAS2ClientId,
          redirect_uri: REDIRECT_URI,
          scope,
          state,
          code_challenge_method: 'S256',
          code_challenge: codeChallenge
        })
        const res = await request.get(localPath(`${authz}?${qs}`))
          .set('Cookie', cookie)
        assert.ok(
          res.status >= 400 && res.status < 500,
          `Bad status code ${res.status}: ${res.text}`
        )
      })
      it('refuses client ID that does not have a matching redirectURI', async () => {
        const res0 = await fetch(mismatchUriClientId)
        assert.strictEqual(res0.status, 200)
        const json0 = await res0.json()
        assert.strictEqual(json0.redirectURI, 'https://mismatch.example/callback')
        assert.notEqual(json0.redirectURI, REDIRECT_URI)
        const qs = querystring.stringify({
          response_type: responseType,
          client_id: mismatchUriClientId,
          redirect_uri: REDIRECT_URI,
          scope,
          state,
          code_challenge_method: 'S256',
          code_challenge: codeChallenge
        })
        const res = await request.get(localPath(`${authz}?${qs}`))
          .set('Cookie', cookie)
        assert.ok(
          res.status >= 400 && res.status < 500,
          `Bad status code ${res.status}: ${res.text}`
        )
      })
    })

    describe('Authorization when unauthenticated', () => {
      let actor = null
      const responseType = 'code'
      const scope = 'read write'
      const state = 'teststate'
      const codeVerifier = base64URLEncode(crypto.randomBytes(32))
      const hash = crypto.createHash('sha256').update(codeVerifier).digest()
      const codeChallenge = base64URLEncode(hash)
      let authz = null
      let username = null
      let password = null

      const cookiesFrom = (res) => (res.headers['set-cookie'] || [])
        .map(value => value.split(';')[0])
        .join('; ')

      before(async () => {
        [username, , password] = await registerUser()
        actor = await userToActor(username)
        authz = actor.endpoints.oauthAuthorizationEndpoint
      })

      it('redirects to login if unauthenticated', async () => {
        const qs = querystring.stringify({
          response_type: responseType,
          client_id: CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          scope,
          state,
          code_challenge_method: 'S256',
          code_challenge: codeChallenge
        })
        const res = await request.get(localPath(`${authz}?${qs}`))
        assert.strictEqual(res.status, 302)
        const location = res.headers.location
        assert.strictEqual(location, '/login')
        const cookie = cookiesFrom(res)
        assert.ok(cookie)

        const res2 = await request.get(localPath(location))
          .set('Cookie', cookie)
        assert.strictEqual(res2.status, 200)

        const res3 = await request.post('/login')
          .type('form')
          .set('Cookie', cookie)
          .send({ username, password })
        const body3 = res3.text
        assert.strictEqual(
          res3.status,
          302,
          `Bad status code ${res3.status}: ${body3}`
        )
        const location2 = res3.headers.location
        assert.ok(location2.startsWith('/endpoint/oauth/authorize'))
        const cookie2 = cookiesFrom(res3)
        const res5 = await request.get(localPath(location2))
          .set('Cookie', cookie2)
        const body5 = res5.text
        assert.strictEqual(
          res5.status,
          200,
          `Bad status code ${res5.status}: ${body5}`
        )
        assert(body5.includes('Authorize'))
        assert(body5.includes(CLIENT_ID))
      })
    })

    describe('OAuth Client ID Metadata Document (CIMD)', async () => {
      let disco = null
      let cookie = null
      const CIMD_ID = 'https://cimd-client.example/client'
      const CIMD_REDIRECT_URI = 'https://cimd-client.example/oauth/callback'
      before(async () => {
        [, , cookie] = await registerActor()
        const cimdClient = {
          client_id: CIMD_ID,
          redirect_uris: [CIMD_REDIRECT_URI],
          token_endpoint_auth_method: 'none',
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          client_name: 'Test scripts for onepage.pub',
          client_uri: 'https://cimd-client.example/',
          logo_uri: 'https://cimd-client.example/logo.png',
          software_id: SOFTWARE_ID,
          software_version: SOFTWARE_VERSION
        }
        nock('https://cimd-client.example')
          .persist()
          .get('/client')
          .reply(200, JSON.stringify(cimdClient), { 'Content-Type': 'application/json' })
      })
      it('can get CIMD client ID', async () => {
        const res = await fetch(CIMD_ID)
        assert.strictEqual(res.status, 200)
        assert.strictEqual(res.headers.get('Content-Type'), 'application/json')
        const body = await res.json()
        assert.strictEqual(typeof body, 'object')
        assert.notEqual(body, null)
        assert.strictEqual(body.client_id, CIMD_ID)
      })
      it(
        'has CIMD flag in OAuth discovery document',

        async () => {
          const res = await request.get('/.well-known/oauth-authorization-server')
          assert.strictEqual(res.status, 200)
          const contentType = res.headers['content-type'].split(';')[0].trim()
          assert.strictEqual(contentType, 'application/json')
          disco = res.body
          assert.ok(disco)
          assert.strictEqual(typeof disco, 'object')
          assert.notEqual(disco, null)
          assert.strictEqual(
            disco.client_id_metadata_document_supported,
            true
          )
        }
      )
      it('Can authorize a client with CIMD', async () => {
        let code = null
        let csrfToken = null
        const scope = 'read write'
        const state = 'teststate'
        const codeVerifier = base64URLEncode(crypto.randomBytes(32))
        const hash = crypto.createHash('sha256').update(codeVerifier).digest()
        const codeChallenge = base64URLEncode(hash)

        const authz = disco.authorization_endpoint

        const responseType = 'code'
        const qs = querystring.stringify({
          response_type: responseType,
          client_id: CIMD_ID,
          redirect_uri: CIMD_REDIRECT_URI,
          scope,
          state,
          code_challenge_method: 'S256',
          code_challenge: codeChallenge
        })
        const res = await request.get(localPath(`${authz}?${qs}`))
          .set('Cookie', cookie)
        const body = res.text
        assert.strictEqual(res.status, 200)
        assert(body.includes('<form'))
        assert(body.includes('submit'))
        csrfToken = body.match(/name="csrf_token" value="(.+?)"/)[1]

        const res2 = await request.post(localPath(authz))
          .type('form')
          .set('Cookie', cookie)
          .send({
            csrf_token: csrfToken,
            client_id: CIMD_ID,
            redirect_uri: CIMD_REDIRECT_URI,
            scope,
            state,
            code_challenge: codeChallenge
          })
        const body2 = res2.text
        assert.strictEqual(
          res2.status,
          302,
          `Bad status code ${res2.status}: ${body2}`
        )
        assert.ok(res2.headers.location)
        const location = res2.headers.location
        assert.strictEqual(
          location.substring(0, CIMD_REDIRECT_URI.length),
          CIMD_REDIRECT_URI
        )
        const locUrl = new URL(location)
        code = locUrl.searchParams.get('code')
        assert.ok(code)
        const state2 = locUrl.searchParams.get('state')
        assert.strictEqual(state2, state)
      })
    })
  })

  describe('Collection pages with mocked remote items', () => {
    const COLLECTION_ITEMS_DOMAIN = 'collection-items.example'

    before(() => {
      nockSetup(COLLECTION_ITEMS_DOMAIN)
    })

    after(async () => {
      try {
        await settle()
      } finally {
        nock.cleanAll()
      }
    })

    describe('Collection page with an ownerless item', () => {
      let actor = null
      let token = null
      let collection = null
      const remoteSelector = { username: 'ownerless', type: 'Note', num: 1, domain: COLLECTION_ITEMS_DOMAIN }
      const remoteObject = {
        id: nockFormat(remoteSelector),
        type: 'Note',
        to: [],
        contentMap: {
          en: 'An ownerless note'
        },
        published: '2023-09-20T00:00:00Z'
      }

      before(async () => {
        [actor, token] = await registerActor()
        remoteObject.to = [actor.id]
        override(remoteSelector, {
          '@context': AS2_CONTEXT,
          ...remoteObject,
          attributedTo: null,
          replies: null,
          shares: null,
          likes: null,
          thread: null,
          context: null,
          'ostatus:conversation': null
        })
        const remoteResponse = await fetch(remoteObject.id)
        assert.strictEqual(remoteResponse.status, 200)
        const servedObject = await remoteResponse.json()
        assert.strictEqual(Object.hasOwn(servedObject, 'attributedTo'), false)
        collection = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Create',
          object: {
            type: 'OrderedCollection',
            nameMap: {
              en: 'Collection containing an ownerless item'
            }
          }
        })
        await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Add',
          object: remoteObject.id,
          target: collection.object.id
        })
      })

      it('can get the collection page without failing', async () => {
        const coll = await getObject(collection.object.id, token)
        const res = await request.get(localPath(idOf(coll.first)))
          .set('Authorization', `Bearer ${token}`)
        assert.strictEqual(res.status, 200, res.text)
      })
    })

    describe('Public collection page with a non-public remote actor item', () => {
      let actor = null
      let token = null
      let collection = null
      const remoteSelector = { username: 'privateactor', domain: COLLECTION_ITEMS_DOMAIN }
      const remoteActor = {
        id: nockFormat(remoteSelector),
        type: 'Person',
        name: 'Private Remote Actor'
      }

      before(async () => {
        [actor, token] = await registerActor()
        override(remoteSelector, {
          '@context': AS2_CONTEXT,
          ...remoteActor,
          preferredUsername: null,
          summary: null,
          inbox: null,
          outbox: null,
          followers: null,
          following: null,
          liked: null,
          to: null,
          publicKey: null,
          url: null,
          endpoints: null
        })
        const remoteResponse = await fetch(remoteActor.id)
        assert.strictEqual(remoteResponse.status, 200)
        const servedActor = await remoteResponse.json()
        for (const property of ['to', 'cc', 'bto', 'bcc', 'audience']) {
          assert.strictEqual(Object.hasOwn(servedActor, property), false)
        }
        collection = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Create',
          object: {
            type: 'OrderedCollection',
            nameMap: {
              en: 'Collection containing a non-public remote actor'
            }
          }
        })
        await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Add',
          object: remoteActor.id,
          target: collection.object.id
        })
      })

      it('includes the remote actor for authenticated readers', async () => {
        const coll = await getObject(collection.object.id, token)
        const page = await getObject(coll.first.id, token)
        const members = page.orderedItems || page.items
        assert(
          members.some((item) => item.id === remoteActor.id)
        )
      })

      it('seekItem finds a remote actor without addressing', async () => {
        const coll = await getObject(collection.object.id, token)
        const page = await getObject(idOf(coll.first), token)
        const members = page.orderedItems || page.items
        assert.ok(members.some((item) => idOf(item) === remoteActor.id))

        const url = new URL(coll.seekItem)
        url.searchParams.set('item', remoteActor.id)
        const res = await request.get(localPath(url))
          .set('Accept', AS2)
          .set('Authorization', `Bearer ${token}`)
          .redirects(0)

        assert.strictEqual(res.status, 308)
        assert.strictEqual(res.headers.location, page.id)
      })

      it('seekItem finds a remote actor without a bearer token', async () => {
        const publicCollection = (await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'Create',
          to: PUBLIC,
          object: {
            type: 'OrderedCollection',
            to: PUBLIC,
            orderedItems: [remoteActor.id]
          }
        })).object
        const collectionRes = await request.get(localPath(publicCollection.id))
          .set('Accept', AS2)
        assert.strictEqual(collectionRes.status, 200)
        const coll = collectionRes.body
        const members = coll.orderedItems || coll.items
        assert.ok(members.some((item) => idOf(item) === remoteActor.id))

        const url = new URL(coll.seekItem)
        url.searchParams.set('item', remoteActor.id)
        const res = await request.get(localPath(url))
          .set('Accept', AS2)
          .redirects(0)

        assert.strictEqual(res.status, 308)
        assert.strictEqual(res.headers.location, coll.id)
      })
    })

    describe('Collection page with a remote item returning cached HTML', () => {
      let actor = null
      let token = null
      let collectionPage = null
      const remoteObject = {
        id: 'https://collection-items.example/wordpress-actor',
        type: 'Person',
        name: 'WordPress Actor',
        to: PUBLIC
      }

      before(async () => {
        [actor, token] = await registerActor()
        nock('https://collection-items.example')
          .persist()
          .get('/wordpress-actor')
          .reply(200, '<!DOCTYPE html><html><body>Cached HTML</body></html>', {
            'Content-Type': 'text/html; charset=utf-8'
          })
        collectionPage = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Create',
          object: {
            type: 'OrderedCollectionPage',
            orderedItems: [remoteObject.id],
            nameMap: {
              en: 'Collection page containing an item with cached HTML'
            }
          }
        })
      })

      it('can get the collection page without failing', async () => {
        const res = await request.get(localPath(collectionPage.object.id))
          .set('Authorization', `Bearer ${token}`)
        assert.strictEqual(res.status, 200, res.text)
      })
    })
  })

  describe('ActivityPub peers', () => {
    const PEER_DOMAIN = 'peer.example'

    before(() => {
      resetAccess()
      resetBodies()
      resetRequestHeaders()
      resetInbox()
      nockSetup(PEER_DOMAIN)
    })

    after(async () => {
      try {
        await settle()
      } finally {
        resetAccess()
        nock.cleanAll()
      }
    })

    const makePeerActor = async (username, domain = PEER_DOMAIN) => {
      const actor = await makeActor(username, domain)
      return JSON.parse(await actor.write({ additional_context: 'https://w3id.org/security/v1' }))
    }

    const makePeerObject = async (username, type, num, extra = {}) => {
      const object = await makeObject(username, type, num, PEER_DOMAIN, extra)
      return JSON.parse(await object.write({ useOriginalContext: true }))
    }

    const makePeerTransitive = async (username, type, num, object) => {
      const objectId = idOf(object)
      const id = nockFormat({ username, type, num, obj: objectId, domain: PEER_DOMAIN })
      const res = await fetch(id)
      assert.strictEqual(res.status, 200)
      const activity = await res.json()
      assert.strictEqual(idOf(activity.object), objectId)
      return activity
    }

    const deliverPeer = async (username, inbox, activity, { fragment = false, domain = PEER_DOMAIN, client = request } = {}) => {
      const body = JSON.stringify({
        '@context': AS2_CONTEXT,
        actor: nockFormat({ username, domain }),
        ...activity
      })
      const date = new Date().toUTCString()
      const digest = `sha-256=${crypto.createHash('sha256').update(body).digest('base64')}`
      const sign = fragment ? nockSignatureFragment : nockSignature
      const signature = await sign({ method: 'POST', url: inbox, date, digest, username, domain })
      return client.post(localPath(inbox))
        .set('Host', LOCAL_HOST)
        .set('Content-Type', AS2_MEDIA_TYPE)
        .set('Signature', signature)
        .set('Date', date)
        .set('Digest', digest)
        .send(body)
    }

    const requestPeerRead = async (username, id, { fragment = false, domain = PEER_DOMAIN, client = request } = {}) => {
      const date = new Date().toUTCString()
      const sign = fragment ? nockSignatureFragment : nockSignature
      const signature = await sign({ method: 'GET', url: id, date, username, domain })
      return client.get(localPath(id))
        .set('Host', LOCAL_HOST)
        .set('Accept', AS2)
        .set('Signature', signature)
        .set('Date', date)
    }

    describe('Remote delivery', () => {
      const username = 'deliverypeer'
      let actor1
      let token1
      let actor2

      before(async () => {
        [actor1, token1] = await registerActor()
        actor2 = await makePeerActor(username)
      })

      it('sends to remote addressees', async () => {
        const obj = await doActivity(actor1, token1, {
          '@context': AS2_CONTEXT,
          type: 'IntransitiveActivity',
          to: actor2.id
        })
        await settle()
        assert.strictEqual(postInbox[username], 1)
        const body = getBody(actor2.inbox)
        assert.ok(body)
        const delivered = JSON.parse(body)
        assert.strictEqual(delivered.id, obj.id)
        assert.strictEqual(delivered.type, obj.type)
        assert.strictEqual(idOf(delivered.actor), actor1.id)
        assert.ok([].concat(delivered.to).some(item => idOf(item) === actor2.id))

        const headers = getRequestHeaders(actor2.inbox)
        assert.ok(headers.signature)
        assert.strictEqual(headers.digest, `sha-256=${crypto.createHash('sha256').update(body).digest('base64')}`)
        const params = Object.fromEntries([...headers.signature.matchAll(/(\w+)="([^"]+)"/g)].map(match => [match[1], match[2]]))
        assert.strictEqual(params.keyId, idOf(actor1.publicKey))
        assert.strictEqual(params.headers, '(request-target) host date digest')
        const inbox = new URL(actor2.inbox)
        const signable = `(request-target): post ${inbox.pathname}\nhost: ${inbox.host}\ndate: ${headers.date}\ndigest: ${headers.digest}`
        const key = await getObject(params.keyId)
        assert.ok(crypto.verify('sha256', Buffer.from(signable), key.publicKeyPem, Buffer.from(params.signature, 'base64')))
      })

      it('receives from remote senders', async () => {
        const obj = {
          id: nockFormat({ username, type: 'Activity', num: 1, domain: PEER_DOMAIN }),
          type: 'IntransitiveActivity',
          to: actor1.id
        }
        const res = await deliverPeer(username, actor1.inbox, obj)
        assert.strictEqual(res.status, 202, res.text)
        const inbox = await getObject(actor1.inbox, token1)
        const inboxPage = await getObject(inbox.first.id, token1)
        assert(inboxPage.orderedItems.some(act => act.id === obj.id))
      })
    })

    const assertFollowPeerDelivery = (inbox, activity, actor, object) => {
      const body = getBody(inbox)
      assert.ok(body)
      const delivered = JSON.parse(body)
      assert.strictEqual(delivered.id, activity.id)
      assert.strictEqual(delivered.type, activity.type)
      assert.strictEqual(idOf(delivered.actor), actor.id)
      assert.strictEqual(idOf(delivered.object), idOf(object))
      return delivered
    }

    describe('Remote Follow Activity', () => {
      const targetUsername = 'followtargetpeer'
      const followerUsername = 'followrequestpeer'
      let follower
      let followerToken
      let publisher
      let publisherToken
      let target
      let remoteFollower
      let outgoingFollow
      let incomingFollow

      before(async () => {
        [follower, followerToken] = await registerActor();
        [publisher, publisherToken] = await registerActor()
        target = await makePeerActor(targetUsername)
        remoteFollower = await makePeerActor(followerUsername)
        outgoingFollow = await doActivity(follower, followerToken, {
          '@context': AS2_CONTEXT,
          to: target.id,
          type: 'Follow',
          object: target.id
        })
        await settle()
        assertFollowPeerDelivery(target.inbox, outgoingFollow, follower, target)
        incomingFollow = await makePeerTransitive(followerUsername, 'Follow', 1, publisher.id)
        const res = await deliverPeer(followerUsername, publisher.inbox, incomingFollow)
        assert.strictEqual(res.status, 202, res.text)
      })

      it('outgoing Follow appears in local pending following', async () => {
        assert(await isInStream(follower.pendingFollowing, outgoingFollow, followerToken))
      })

      it('incoming Follow appears in local pending followers', async () => {
        assert(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken))
      })

      it('incoming Follow does not create an accepted follower', async () => {
        assert(!(await isInStream(publisher.followers, remoteFollower, publisherToken)))
      })

      it('outgoing Follow does not create a following relationship', async () => {
        assert(!(await isInStream(follower.following, target, followerToken)))
      })
    })

    describe('Remote Accept Follow Activity', () => {
      const targetUsername = 'accepttargetpeer'
      const followerUsername = 'acceptrequestpeer'
      let follower
      let followerToken
      let publisher
      let publisherToken
      let target
      let remoteFollower
      let outgoingFollow
      let incomingFollow
      let outgoingAccept

      before(async () => {
        [follower, followerToken] = await registerActor();
        [publisher, publisherToken] = await registerActor()
        target = await makePeerActor(targetUsername)
        remoteFollower = await makePeerActor(followerUsername)
        outgoingFollow = await doActivity(follower, followerToken, {
          '@context': AS2_CONTEXT,
          to: target.id,
          type: 'Follow',
          object: target.id
        })
        await settle()
        assertFollowPeerDelivery(target.inbox, outgoingFollow, follower, target)
        assert(await isInStream(follower.pendingFollowing, outgoingFollow, followerToken))
        assert(!(await isInStream(follower.following, target, followerToken)))
        const incomingAccept = await makePeerTransitive(targetUsername, 'Accept', 1, outgoingFollow.id)
        const accepted = await deliverPeer(targetUsername, follower.inbox, incomingAccept)
        assert.strictEqual(accepted.status, 202, accepted.text)

        incomingFollow = await makePeerTransitive(followerUsername, 'Follow', 1, publisher.id)
        const followed = await deliverPeer(followerUsername, publisher.inbox, incomingFollow)
        assert.strictEqual(followed.status, 202, followed.text)
        assert(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken))
        assert(!(await isInStream(publisher.followers, remoteFollower, publisherToken)))
        outgoingAccept = await doActivity(publisher, publisherToken, {
          '@context': AS2_CONTEXT,
          to: remoteFollower.id,
          type: 'Accept',
          object: incomingFollow.id
        })
        await settle()
        assertFollowPeerDelivery(remoteFollower.inbox, outgoingAccept, publisher, incomingFollow)
      })

      it('incoming Accept removes local pending following', async () => {
        assert(!(await isInStream(follower.pendingFollowing, outgoingFollow, followerToken)))
      })

      it('outgoing Accept removes local pending followers', async () => {
        assert(!(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken)))
      })

      it('outgoing Accept adds the remote actor to local followers', async () => {
        assert(await isInStream(publisher.followers, remoteFollower, publisherToken))
      })

      it('incoming Accept adds the remote actor to local following', async () => {
        assert(await isInStream(follower.following, target, followerToken))
      })

      it('accepted remote follower receives followers-only posts', async () => {
        const before = postInbox[followerUsername] || 0
        const createNote = await doActivity(publisher, publisherToken, {
          '@context': AS2_CONTEXT,
          to: publisher.followers,
          type: 'Note',
          contentMap: { en: 'Hello, followers!' }
        })
        await settle()
        assert.strictEqual(postInbox[followerUsername], before + 1)
        assertFollowPeerDelivery(remoteFollower.inbox, createNote, publisher, createNote.object)
      })

      it('accepted remote follower receives public posts', async () => {
        const before = postInbox[followerUsername] || 0
        const createNote = await doActivity(publisher, publisherToken, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Note',
          contentMap: { en: 'Hello, everyone!' }
        })
        await settle()
        assert.strictEqual(postInbox[followerUsername], before + 1)
        assertFollowPeerDelivery(remoteFollower.inbox, createNote, publisher, createNote.object)
      })
    })

    describe('Remote Reject Follow Activity', () => {
      const targetUsername = 'rejecttargetpeer'
      const followerUsername = 'rejectrequestpeer'
      let follower
      let followerToken
      let publisher
      let publisherToken
      let target
      let remoteFollower
      let outgoingFollow
      let incomingFollow
      let outgoingReject

      before(async () => {
        [follower, followerToken] = await registerActor();
        [publisher, publisherToken] = await registerActor()
        target = await makePeerActor(targetUsername)
        remoteFollower = await makePeerActor(followerUsername)
        outgoingFollow = await doActivity(follower, followerToken, {
          '@context': AS2_CONTEXT,
          to: target.id,
          type: 'Follow',
          object: target.id
        })
        await settle()
        assertFollowPeerDelivery(target.inbox, outgoingFollow, follower, target)
        assert(await isInStream(follower.pendingFollowing, outgoingFollow, followerToken))
        assert(!(await isInStream(follower.following, target, followerToken)))
        const incomingReject = await makePeerTransitive(targetUsername, 'Reject', 1, outgoingFollow.id)
        const rejected = await deliverPeer(targetUsername, follower.inbox, incomingReject)
        assert.strictEqual(rejected.status, 202, rejected.text)

        incomingFollow = await makePeerTransitive(followerUsername, 'Follow', 1, publisher.id)
        const followed = await deliverPeer(followerUsername, publisher.inbox, incomingFollow)
        assert.strictEqual(followed.status, 202, followed.text)
        assert(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken))
        assert(!(await isInStream(publisher.followers, remoteFollower, publisherToken)))
        outgoingReject = await doActivity(publisher, publisherToken, {
          '@context': AS2_CONTEXT,
          to: remoteFollower.id,
          type: 'Reject',
          object: incomingFollow.id
        })
        await settle()
        assertFollowPeerDelivery(remoteFollower.inbox, outgoingReject, publisher, incomingFollow)
      })

      it('incoming Reject removes local pending following', async () => {
        assert(!(await isInStream(follower.pendingFollowing, outgoingFollow, followerToken)))
      })

      it('outgoing Reject removes local pending followers', async () => {
        assert(!(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken)))
      })

      it('outgoing Reject does not add an accepted follower', async () => {
        assert(!(await isInStream(publisher.followers, remoteFollower, publisherToken)))
      })

      it('incoming Reject does not add a following relationship', async () => {
        assert(!(await isInStream(follower.following, target, followerToken)))
      })

      it('rejected remote follower does not receive followers-only posts', async () => {
        const before = postInbox[followerUsername] || 0
        await doActivity(publisher, publisherToken, {
          '@context': AS2_CONTEXT,
          to: publisher.followers,
          type: 'Note',
          contentMap: { en: 'Hello, followers!' }
        })
        await settle()
        assert.strictEqual(postInbox[followerUsername], before)
        assertFollowPeerDelivery(remoteFollower.inbox, outgoingReject, publisher, incomingFollow)
      })

      it('rejected remote follower does not receive public posts', async () => {
        const before = postInbox[followerUsername] || 0
        await doActivity(publisher, publisherToken, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Note',
          contentMap: { en: 'Hello, everyone!' }
        })
        await settle()
        assert.strictEqual(postInbox[followerUsername], before)
        assertFollowPeerDelivery(remoteFollower.inbox, outgoingReject, publisher, incomingFollow)
      })
    })

    describe('Remote Undo Follow Activity', () => {
      const followerUsername = 'acceptedundofollower'
      const followedUsername = 'acceptedundofollowed'
      let publisher
      let publisherToken
      let subscriber
      let subscriberToken
      let remoteFollower
      let remoteFollowed
      let incomingFollow
      let outgoingFollow

      before(async () => {
        [publisher, publisherToken] = await registerActor();
        [subscriber, subscriberToken] = await registerActor()
        remoteFollower = await makePeerActor(followerUsername)
        remoteFollowed = await makePeerActor(followedUsername)

        incomingFollow = await makePeerTransitive(followerUsername, 'Follow', 1, publisher.id)
        const followed = await deliverPeer(followerUsername, publisher.inbox, {
          ...incomingFollow,
          to: [publisher.id]
        })
        assert.strictEqual(followed.status, 202, followed.text)
        assert(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken))
        await doActivity(publisher, publisherToken, {
          type: 'Accept',
          to: [remoteFollower.id],
          object: incomingFollow.id
        })
        await settle()
        assert(await isInStream(publisher.followers, remoteFollower, publisherToken))
        assert(!(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken)))

        outgoingFollow = await doActivity(subscriber, subscriberToken, {
          type: 'Follow',
          to: [remoteFollowed.id],
          object: remoteFollowed.id
        })
        await settle()
        assert(await isInStream(subscriber.pendingFollowing, outgoingFollow, subscriberToken))
        const accept = await makePeerTransitive(followedUsername, 'Accept', 1, outgoingFollow.id)
        const accepted = await deliverPeer(followedUsername, subscriber.inbox, {
          ...accept,
          to: [subscriber.id]
        })
        assert.strictEqual(accepted.status, 202, accepted.text)
        assert(await isInStream(subscriber.following, remoteFollowed, subscriberToken))
        assert(!(await isInStream(subscriber.pendingFollowing, outgoingFollow, subscriberToken)))

        const outgoingUndo = await doActivity(subscriber, subscriberToken, {
          type: 'Undo',
          to: [remoteFollowed.id],
          cc: [PUBLIC],
          object: outgoingFollow.id
        })
        await settle()
        const body = getBody(remoteFollowed.inbox)
        assert.ok(body)
        const delivered = JSON.parse(body)
        assert.strictEqual(delivered.id, outgoingUndo.id)
        assert.strictEqual(delivered.type, 'Undo')
        assert.strictEqual(idOf(delivered.actor), subscriber.id)
        assert.strictEqual(idOf(delivered.object), outgoingFollow.id)
        assert.ok([].concat(delivered.to).some(item => idOf(item) === remoteFollowed.id))

        const incomingUndo = await makePeerTransitive(followerUsername, 'Undo', 1, incomingFollow.id)
        const undone = await deliverPeer(followerUsername, publisher.inbox, {
          ...incomingUndo,
          to: [publisher.id],
          cc: [PUBLIC]
        })
        assert.strictEqual(undone.status, 202, undone.text)
      })

      it('removes the remote actor from local followers after an incoming Undo', async () => {
        assert(!(await isInStream(publisher.followers, remoteFollower, publisherToken)))
      })

      it('removes the remote actor from local following after an outgoing Undo', async () => {
        assert(!(await isInStream(subscriber.following, remoteFollowed, subscriberToken)))
      })

      it('leaves no pending follower after undoing the accepted incoming Follow', async () => {
        assert(!(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken)))
      })

      it('leaves no pending following after undoing the accepted outgoing Follow', async () => {
        assert(!(await isInStream(subscriber.pendingFollowing, outgoingFollow, subscriberToken)))
      })
    })

    describe('Remote Undo Pending Follow Activity', () => {
      const followerUsername = 'pendingundofollower'
      const followedUsername = 'pendingundofollowed'
      let publisher
      let publisherToken
      let subscriber
      let subscriberToken
      let remoteFollower
      let remoteFollowed
      let incomingFollow
      let outgoingFollow

      before(async () => {
        [publisher, publisherToken] = await registerActor();
        [subscriber, subscriberToken] = await registerActor()
        remoteFollower = await makePeerActor(followerUsername)
        remoteFollowed = await makePeerActor(followedUsername)

        incomingFollow = await makePeerTransitive(followerUsername, 'Follow', 1, publisher.id)
        const followed = await deliverPeer(followerUsername, publisher.inbox, {
          ...incomingFollow,
          to: [publisher.id]
        })
        assert.strictEqual(followed.status, 202, followed.text)
        assert(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken))
        assert(!(await isInStream(publisher.followers, remoteFollower, publisherToken)))

        outgoingFollow = await doActivity(subscriber, subscriberToken, {
          type: 'Follow',
          to: [remoteFollowed.id],
          object: remoteFollowed.id
        })
        await settle()
        assert(await isInStream(subscriber.pendingFollowing, outgoingFollow, subscriberToken))
        assert(!(await isInStream(subscriber.following, remoteFollowed, subscriberToken)))

        const outgoingUndo = await doActivity(subscriber, subscriberToken, {
          type: 'Undo',
          to: [remoteFollowed.id],
          object: outgoingFollow.id
        })
        await settle()
        const body = getBody(remoteFollowed.inbox)
        assert.ok(body)
        const delivered = JSON.parse(body)
        assert.strictEqual(delivered.id, outgoingUndo.id)
        assert.strictEqual(delivered.type, 'Undo')
        assert.strictEqual(idOf(delivered.actor), subscriber.id)
        assert.strictEqual(idOf(delivered.object), outgoingFollow.id)
        assert.ok([].concat(delivered.to).some(item => idOf(item) === remoteFollowed.id))

        const incomingUndo = await makePeerTransitive(followerUsername, 'Undo', 1, incomingFollow.id)
        const undone = await deliverPeer(followerUsername, publisher.inbox, {
          ...incomingUndo,
          to: [publisher.id]
        })
        assert.strictEqual(undone.status, 202, undone.text)
      })

      it('does not add the remote actor to local followers when undoing a pending Follow', async () => {
        assert(!(await isInStream(publisher.followers, remoteFollower, publisherToken)))
      })

      it('does not add the remote actor to local following when undoing a pending Follow', async () => {
        assert(!(await isInStream(subscriber.following, remoteFollowed, subscriberToken)))
      })

      it('removes the incoming Follow from local pending followers', async () => {
        assert(!(await isInStream(publisher.pendingFollowers, incomingFollow, publisherToken)))
      })

      it('removes the outgoing Follow from local pending following', async () => {
        assert(!(await isInStream(subscriber.pendingFollowing, outgoingFollow, subscriberToken)))
      })
    })

    describe('Remote Create Activity', () => {
      const username = 'createactivitypeer'
      let actor
      let token
      let remoteActor
      let remoteNote
      let createNote

      before(async () => {
        [actor, token] = await registerActor()
        remoteActor = await makePeerActor(username)
        remoteNote = await makePeerObject(username, 'Note', 1)
        createNote = await makePeerTransitive(username, 'Create', 1, remoteNote.id)
        const res = await deliverPeer(username, actor.inbox, {
          ...createNote,
          to: [actor.id]
        })
        assert.strictEqual(res.status, 202, res.text)
      })

      it("note appears in the actor's inbox", async () => {
        assert(await isInStream(actor.inbox, createNote, token))
        const activities = await getMembers(actor.inbox, token)
        const received = activities.find(item => item.id === createNote.id)
        assert.strictEqual(idOf(received.object), remoteNote.id)
      })

      it("reply appears in other's inbox", async () => {
        const reply = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'Create',
          to: [remoteActor.id],
          cc: [PUBLIC],
          object: {
            type: 'Note',
            contentMap: { en: 'Hello, back!' },
            inReplyTo: remoteNote.id
          }
        })
        await settle()
        const body = getBody(remoteActor.inbox)
        assert.ok(body)
        const delivered = JSON.parse(body)
        assert.strictEqual(delivered.id, reply.id)
        assert.strictEqual(delivered.type, 'Create')
        assert.strictEqual(idOf(delivered.actor), actor.id)
        assert.strictEqual(idOf(delivered.object), reply.object.id)
        assert.strictEqual(idOf(delivered.object.inReplyTo), remoteNote.id)
        assert.strictEqual(delivered.object.contentMap.en, 'Hello, back!')
        assert.ok([].concat(delivered.to).some(item => idOf(item) === remoteActor.id))
      })

      it("reply appears in original note's replies", async () => {
        const original = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'Create',
          to: [PUBLIC],
          object: {
            type: 'Note',
            contentMap: { en: 'Hello, world!' }
          }
        })
        assert.deepStrictEqual(await getMembers(original.object.replies, token), [])

        const replySelector = { username, type: 'Note', num: 2, domain: PEER_DOMAIN }
        const replyProperties = {
          to: [actor.id, PUBLIC],
          inReplyTo: original.object.id,
          contentMap: { en: 'Hello, back!' }
        }
        override(replySelector, replyProperties)
        const reply = await makePeerObject(username, 'Note', 2, replyProperties)
        const incoming = {
          id: nockFormat({ username, type: 'Create', num: 2, domain: PEER_DOMAIN }),
          type: 'Create',
          actor: remoteActor.id,
          to: [actor.id, PUBLIC],
          object: reply
        }
        const res = await deliverPeer(username, actor.inbox, incoming)
        assert.strictEqual(res.status, 202, res.text)

        const replies = await getMembers(original.object.replies, token)
        assert.strictEqual(replies.length, 1)
        assert.strictEqual(replies[0].id, reply.id)
        assert.strictEqual(idOf(replies[0].inReplyTo), original.object.id)
        assert.strictEqual(replies[0].contentMap.en, 'Hello, back!')
      })
    })

    describe('Remote Update Activity', () => {
      const username = 'updateactivitypeer'
      const noteSelector = { username, type: 'Note', num: 1, domain: PEER_DOMAIN }
      let actor
      let token
      let remoteNote
      let createNote
      let updateNote

      before(async () => {
        [actor, token] = await registerActor()
        const remoteActor = await makePeerActor(username)
        const original = { contentMap: { en: 'Hello, world!' } }
        override(noteSelector, original)
        remoteNote = await makePeerObject(username, 'Note', 1, original)
        const createSelector = { username, type: 'Create', num: 1, domain: PEER_DOMAIN }
        createNote = {
          id: nockFormat(createSelector),
          type: 'Create',
          actor: remoteActor.id,
          to: [actor.id, PUBLIC],
          object: remoteNote
        }
        override(createSelector, createNote)
        const created = await deliverPeer(username, actor.inbox, createNote)
        assert.strictEqual(created.status, 202, created.text)
        const cached = await getProxy(remoteNote.id, actor, token)
        assert.strictEqual(cached.contentMap.en, original.contentMap.en)
        const originalActivities = await getMembers(actor.inbox, token)
        const originalCreate = originalActivities.find(item => item.id === createNote.id)
        assert.strictEqual(originalCreate.object?.contentMap?.en, original.contentMap.en)

        const updated = {
          contentMap: { en: 'Hello, world! (updated)' },
          updated: '2026-12-02T12:00:00Z'
        }
        override(noteSelector, updated)
        resetRequestHeaders()
        const stillCached = await getProxy(remoteNote.id, actor, token)
        assert.strictEqual(stillCached.contentMap.en, original.contentMap.en)
        assert.strictEqual(getRequestHeaders(remoteNote.id), undefined)

        const updateSelector = { username, type: 'Update', num: 1, domain: PEER_DOMAIN }
        updateNote = {
          id: nockFormat(updateSelector),
          type: 'Update',
          actor: remoteActor.id,
          to: [actor.id, PUBLIC],
          object: await makePeerObject(username, 'Note', 1, updated)
        }
        override(updateSelector, updateNote)
        const response = await deliverPeer(username, actor.inbox, updateNote)
        assert.strictEqual(response.status, 202, response.text)
        await settle()
      })

      it('correct value in proxy', async () => {
        const note = await getProxy(remoteNote.id, actor, token)
        assert.strictEqual(note.contentMap.en, 'Hello, world! (updated)')
        assert.ok(getRequestHeaders(remoteNote.id))
      })

      it('correct value for update in inbox', async () => {
        const activities = await getMembers(actor.inbox, token)
        const update = activities.find(item => item.id === updateNote.id)
        assert.strictEqual(update.object?.contentMap?.en, 'Hello, world! (updated)')
      })

      it('correct value for create in inbox', async () => {
        const activities = await getMembers(actor.inbox, token)
        const create = activities.find(item => item.id === createNote.id)
        assert.strictEqual(create.object?.contentMap?.en, 'Hello, world! (updated)')
      })
    })

    describe('Remote Delete Activity', () => {
      const username = 'deleteactivitypeer'
      const noteSelector = { username, type: 'Note', num: 1, domain: PEER_DOMAIN }
      let actor
      let token
      let remoteNote
      let createNote

      before(async () => {
        [actor, token] = await registerActor()
        const remoteActor = await makePeerActor(username)
        const properties = { contentMap: { en: 'Hello, world!' } }
        override(noteSelector, properties)
        remoteNote = await makePeerObject(username, 'Note', 1, properties)
        const createSelector = { username, type: 'Create', num: 1, domain: PEER_DOMAIN }
        createNote = {
          '@context': AS2_CONTEXT,
          id: nockFormat(createSelector),
          type: 'Create',
          actor: remoteActor.id,
          to: [PUBLIC],
          object: remoteNote
        }
        override(createSelector, createNote)
        const created = await deliverPeer(username, actor.inbox, createNote)
        assert.strictEqual(created.status, 202, created.text)
        const original = await getProxy(remoteNote.id, actor, token)
        assert.strictEqual(original.type, 'Note')
        assert.strictEqual(original.contentMap.en, 'Hello, world!')

        override(noteSelector, {
          type: 'Tombstone',
          formerType: 'Note',
          deleted: new Date().toISOString(),
          contentMap: null
        })
        resetRequestHeaders()
        const cached = await getProxy(remoteNote.id, actor, token)
        assert.strictEqual(cached.type, 'Note')
        assert.strictEqual(cached.contentMap.en, 'Hello, world!')
        assert.strictEqual(getRequestHeaders(remoteNote.id), undefined)

        const deleteSelector = { username, type: 'Delete', num: 1, domain: PEER_DOMAIN }
        const deleted = {
          '@context': AS2_CONTEXT,
          id: nockFormat(deleteSelector),
          type: 'Delete',
          actor: remoteActor.id,
          to: [PUBLIC],
          object: remoteNote.id
        }
        override(deleteSelector, deleted)
        const delivered = await deliverPeer(username, actor.inbox, deleted)
        assert.strictEqual(delivered.status, 202, delivered.text)
      })

      it('correct value in proxy', async () => {
        const res = await request.post(localPath(actor.endpoints.proxyUrl))
          .type('form')
          .set('Authorization', `Bearer ${token}`)
          .send({ id: remoteNote.id })
        assert.strictEqual(res.status, 410, res.text)
        assert.strictEqual(res.body.id, remoteNote.id)
        assert.strictEqual(res.body.type, 'Tombstone')
        assert.ok(getRequestHeaders(remoteNote.id))
      })

      it('correct value for create in inbox', async () => {
        const activities = await getMembers(actor.inbox, token)
        const create = activities.find(activity => activity.id === createNote.id)
        assert.ok(create)
        assert.strictEqual(create.object?.id, remoteNote.id)
        assert.strictEqual(create.object?.type, 'Tombstone')
      })
    })

    describe('Remote Remove Activity', () => {
      const username = 'removeactivitypeer'
      const collectionSelector = { username, type: 'PagedCollection', num: 1, domain: PEER_DOMAIN }
      const collectionId = nockFormat(collectionSelector)
      let actor
      let token

      before(async () => {
        [actor, token] = await registerActor()
        await makePeerActor(username)
        const note = await makePeerObject(username, 'Note', 1)
        override(collectionSelector, { nameMap: { en: 'Greatest greetings' } })
        addToCollection(username, 1, note.id, PEER_DOMAIN)
        const original = await getProxy(collectionId, actor, token)
        assert.strictEqual(original.totalItems, 1)
        const page = await getProxy(idOf(original.first), actor, token)
        assert.ok([].concat(page.items).some(item => idOf(item) === note.id))

        removeFromCollection(username, 1, note.id, PEER_DOMAIN)
        resetRequestHeaders()
        const cached = await getProxy(collectionId, actor, token)
        assert.strictEqual(cached.totalItems, 1)
        assert.strictEqual(getRequestHeaders(collectionId), undefined)

        const remove = await makePeerTransitive(username, 'Remove', 1, note.id)
        const res = await deliverPeer(username, actor.inbox, {
          ...remove,
          target: collectionId,
          to: [actor.id]
        })
        assert.strictEqual(res.status, 202, res.text)
      })

      it('correct count in proxy', async () => {
        resetRequestHeaders()
        const album = await getProxy(collectionId, actor, token)
        assert.strictEqual(album.id, collectionId)
        assert.strictEqual(album.totalItems, 0)
        assert.ok(getRequestHeaders(collectionId), 'Remove must invalidate the cached collection')
      })
    })

    describe('Remote Like Activity', () => {
      const username = 'likeactivitypeer'
      let actor
      let token
      let createNote
      let like

      before(async () => {
        [actor, token] = await registerActor()
        await makePeerActor(username)
        createNote = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'Create',
          to: [PUBLIC],
          object: {
            type: 'Note',
            contentMap: { en: 'Hello, world!' }
          }
        })
        await settle()
        const likes = await getObject(createNote.object.likes.id, token)
        assert.strictEqual(likes.totalItems, 0)
        like = await makePeerTransitive(username, 'Like', 1, createNote.object.id)
        const res = await deliverPeer(username, actor.inbox, {
          ...like,
          to: [actor.id],
          cc: [PUBLIC]
        })
        assert.strictEqual(res.status, 202, res.text)
      })

      it('like is in the likes collection', async () => {
        assert(await isInStream(createNote.object.likes, like, token))
      })

      it('likes total count is correct', async () => {
        const likes = await getObject(createNote.object.likes.id, token)
        assert.strictEqual(likes.totalItems, 1)
      })
    })

    describe('Remote Announce Activity', () => {
      const username = 'announceactivitypeer'
      let actor
      let token
      let createNote
      let announce

      before(async () => {
        [actor, token] = await registerActor()
        await makePeerActor(username)
        createNote = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          type: 'Create',
          to: [PUBLIC],
          object: {
            type: 'Note',
            contentMap: { en: 'Hello, world!' }
          }
        })
        await settle()
        const shares = await getObject(createNote.object.shares.id, token)
        assert.strictEqual(shares.totalItems, 0)
        announce = await makePeerTransitive(username, 'Announce', 1, createNote.object.id)
        const res = await deliverPeer(username, actor.inbox, {
          ...announce,
          to: [actor.id],
          cc: [PUBLIC]
        })
        assert.strictEqual(res.status, 202, res.text)
      })

      it('share is in the shares collection', async () => {
        assert(await isInStream(createNote.object.shares, announce, token))
        const shares = await getObject(createNote.object.shares.id, token)
        assert.strictEqual(shares.totalItems, 1)
      })
    })

    describe('Remote Add Activity', () => {
      const username = 'addactivitypeer'
      let actor
      let token
      let collectionId

      before(async () => {
        [actor, token] = await registerActor()
        await makePeerActor(username)
        collectionId = nockFormat({ username, type: 'PagedCollection', num: 1, domain: PEER_DOMAIN })
        const collection = await getProxy(collectionId, actor, token)
        assert.strictEqual(collection.type, 'Collection')
        assert.strictEqual(collection.totalItems, 0)
        const noteId = nockFormat({ username, type: 'Note', num: 1, domain: PEER_DOMAIN })
        addToCollection(username, 1, noteId, PEER_DOMAIN)
        const cached = await getProxy(collectionId, actor, token)
        assert.strictEqual(cached.totalItems, 0)
        const add = await makePeerTransitive(username, 'Add', 1, noteId)
        const res = await deliverPeer(username, actor.inbox, {
          ...add,
          target: collectionId,
          to: [actor.id]
        })
        assert.strictEqual(res.status, 202, res.text)
      })

      it('correct count in proxy', async () => {
        const album = await getProxy(collectionId, actor, token)
        assert.strictEqual(album.id, collectionId)
        assert.strictEqual(album.totalItems, 1)
      })
    })

    describe('Proxy URL', () => {
      const username = 'proxyaccesspeer'
      let actor1
      let token1
      let actor2
      let actor3
      let token3
      let pub
      let priv
      let followers
      let self

      const mockNote = async (num, audience, allowedActors, content) => {
        const selector = { username, type: 'Note', num, domain: PEER_DOMAIN }
        const properties = { to: audience, contentMap: { en: content } }
        override(selector, properties)
        if (allowedActors === null) {
          allowAll(selector)
        } else {
          denyAll(selector)
          for (const actorId of allowedActors) {
            allow(selector, actorId)
          }
        }
        const note = await makePeerObject(username, 'Note', num, properties)
        return { note, isPublic: audience.includes(PUBLIC) }
      }

      const checkProxy = async (fixture, actor, token, status) => {
        resetRequestHeaders()
        assert.strictEqual(getRequestHeaders(fixture.note.id), undefined)
        const res = await request.post(localPath(actor.endpoints.proxyUrl))
          .type('form')
          .set('Authorization', `Bearer ${token}`)
          .send({ id: fixture.note.id })
        assert.strictEqual(res.status, status, res.text)
        const headers = getRequestHeaders(fixture.note.id)
        if (!fixture.isPublic) {
          assert.ok(headers, 'Restricted notes must be fetched for each reader')
        }
        if (headers) {
          const keyId = (headers.signature || '').match(/(?:^|,)\s*keyId="([^"]+)"/)?.[1]
          assert.strictEqual(keyId, idOf(actor.publicKey))
        }
        if (status === 200) {
          assert.deepStrictEqual(res.body, fixture.note)
        }
      }

      before(async () => {
        [actor1, token1] = await registerActor();
        [actor3, token3] = await registerActor()
        actor2 = await makePeerActor(username)
        addFollower(username, actor1.id, PEER_DOMAIN)
        for (const actor of [actor1, actor2, actor3]) {
          mapActor(idOf(actor.publicKey), actor.id)
        }
        pub = await mockNote(1, [PUBLIC], null, 'Hello, world!')
        priv = await mockNote(2, [actor1.id], [actor1.id], `Hello, ${actor1.name}!`)
        followers = await mockNote(3, [idOf(actor2.followers)], [actor1.id], 'Hello, followers!')
        self = await mockNote(4, [actor2.id], [actor2.id], 'Hello, self!')
      })

      for (const [description, body] of [
        ['a missing id', {}],
        ['an empty id', { id: '' }],
        ['a malformed URL', { id: 'https://' }],
        ['a relative URL', { id: '/notes/1' }],
        ['a double-encoded id', { id: encodeURIComponent('https://peer.example/notes/1') }],
        ['an HTTP URL', { id: 'http://peer.example/notes/1' }],
        ['an FTP URL', { id: 'ftp://peer.example/notes/1' }],
        ['multiple ids', { id: ['https://peer.example/notes/1', 'https://peer.example/notes/2'] }]
      ]) {
        it(`returns 400 for ${description}`, async () => {
          const res = await request.post(localPath(actor1.endpoints.proxyUrl))
            .type('form')
            .set('Authorization', `Bearer ${token1}`)
            .send(body)
          assert.strictEqual(res.status, 400, res.text)
        })
      }

      it('follower can get public note through proxy', async () => {
        await checkProxy(pub, actor1, token1, 200)
      })

      it('follower can get private note through proxy', async () => {
        await checkProxy(priv, actor1, token1, 200)
      })

      it('follower can get followers-only note through proxy', async () => {
        await checkProxy(followers, actor1, token1, 200)
      })

      it('follower cannot get self-only note through proxy', async () => {
        await checkProxy(self, actor1, token1, 404)
      })

      it('random can get public note through proxy', async () => {
        await checkProxy(pub, actor3, token3, 200)
      })

      it('random cannot get private note through proxy', async () => {
        await checkProxy(priv, actor3, token3, 404)
      })

      it('random cannot get followers-only note through proxy', async () => {
        await checkProxy(followers, actor3, token3, 404)
      })

      it('random cannot get self-only note through proxy', async () => {
        await checkProxy(self, actor3, token3, 404)
      })
    })

    describe('Link types', () => {
      const username = 'linktypespeer'
      let actor1
      let token1
      let actor2
      let actor3
      let nextObject = 0

      before(async () => {
        [actor1, token1] = await registerActor();
        [actor3] = await registerActor()
        actor2 = await makePeerActor(username)
      })

      function testType (desc, src, testFn) {
        const num = ++nextObject
        let activity
        let object
        const makeRemoteObject = (objectNum) => {
          const properties = structuredClone(typeof src === 'function' ? src() : src)
          const selector = { username, type: properties.type, num: objectNum, domain: PEER_DOMAIN }
          const remoteObject = {
            '@context': AS2_CONTEXT,
            ...properties,
            id: nockFormat(selector),
            attributedTo: actor2.id,
            to: [PUBLIC]
          }
          override(selector, remoteObject)
          return remoteObject
        }

        it('can create ' + desc, async () => {
          activity = await doActivity(actor1, token1, {
            type: 'Create',
            to: [PUBLIC, actor2.id],
            object: typeof src === 'function' ? src() : src
          })
          object = activity.object
          testFn(object)
        })

        it('can retrieve ' + desc, async () => {
          const fetched = await getObject(object.id, token1)
          testFn(fetched)
        })

        it('can retrieve from the outbox ' + desc, async () => {
          await settle()
          const outbox = await getObject(actor1.outbox, token1)
          const outboxPage = await getObject(idOf(outbox.first), token1)
          const foundActivity = outboxPage.orderedItems.find(item => item.id === activity.id)
          assert.ok(foundActivity)
          testFn(foundActivity.object)
        })

        it('can deliver to a mocked remote inbox ' + desc, async () => {
          await settle()
          const body = getBody(actor2.inbox)
          assert.ok(body)
          const delivered = JSON.parse(body)
          assert.strictEqual(delivered.id, activity.id)
          assert.strictEqual(delivered.type, 'Create')
          assert.strictEqual(idOf(delivered.actor), actor1.id)
          assert.strictEqual(idOf(delivered.object), object.id)
          assert.ok([].concat(delivered.to).some(item => idOf(item) === actor2.id))
          testFn(delivered.object)
        })

        it('can retrieve from the inbox after a signed remote Create ' + desc, async () => {
          const remoteObject = makeRemoteObject(num)
          const selector = { username, type: 'Create', num, domain: PEER_DOMAIN }
          const incoming = {
            '@context': AS2_CONTEXT,
            id: nockFormat(selector),
            type: 'Create',
            actor: actor2.id,
            to: [actor1.id],
            cc: [PUBLIC],
            object: remoteObject
          }
          override(selector, incoming)
          const res = await deliverPeer(username, actor1.inbox, incoming)
          assert.strictEqual(res.status, 202, res.text)
          const inbox = await getObject(actor1.inbox, token1)
          const page = await getObject(idOf(inbox.first), token1)
          const foundActivity = page.orderedItems.find(item => item.id === incoming.id)
          assert.ok(foundActivity)
          assert.strictEqual(idOf(foundActivity.actor), actor2.id)
          assert.strictEqual(idOf(foundActivity.object), remoteObject.id)
          testFn(foundActivity.object)
        })

        it('can retrieve through the local proxy ' + desc, async () => {
          const remoteObject = makeRemoteObject(num + 1000)
          assert.strictEqual(getRequestHeaders(remoteObject.id), undefined)
          const res = await request.post(localPath(actor1.endpoints.proxyUrl))
            .type('form')
            .set('Authorization', `Bearer ${token1}`)
            .send({ id: remoteObject.id })
            .expect(200)
          assert.ok(getRequestHeaders(remoteObject.id))
          assert.strictEqual(res.body.id, remoteObject.id)
          testFn(res.body)
        })
      }

      testType('image with Link as url',
        {
          type: 'Image',
          name: 'My image',
          url: {
            type: 'Link',
            mediaType: 'image/png',
            href: 'https://example.com/images/mypicture.png'
          }
        },
        (object) => {
          assert.equal(typeof object.url, 'object')
          assert.equal(object.url.type, 'Link')
          assert.equal(object.url.mediaType, 'image/png')
          assert.equal(object.url.href, 'https://example.com/images/mypicture.png')
        }
      )

      testType('image with array of Link as url',
        {
          type: 'Image',
          name: 'My image',
          url: [{
            type: 'Link',
            mediaType: 'image/webp',
            href: 'https://example.com/images/mypicture.webp'
          },
          {
            type: 'Link',
            mediaType: 'image/jpeg',
            href: 'https://example.com/images/mypicture.jpeg'
          }]
        },
        (object) => {
          assert.ok(Array.isArray(object.url))
          assert.strictEqual(object.url.length, 2)
          assert.equal(typeof object.url[0], 'object')
          assert.equal(object.url[0].type, 'Link')
          assert.equal(object.url[0].mediaType, 'image/webp')
          assert.equal(object.url[0].href, 'https://example.com/images/mypicture.webp')
          assert.equal(typeof object.url[1], 'object')
          assert.equal(object.url[1].type, 'Link')
          assert.equal(object.url[1].mediaType, 'image/jpeg')
          assert.equal(object.url[1].href, 'https://example.com/images/mypicture.jpeg')
        })

      testType('note with Hashtag as tag',
        {
          type: 'Note',
          content: 'Hello, world! <a href="https://example.com/tag/greeting">#greeting</a>',
          tag: {
            type: 'Hashtag',
            name: '#greeting',
            href: 'https://example.com/tag/greeting'
          }
        },
        (object) => {
          assert.equal(typeof object.tag, 'object')
          assert.equal(object.tag.type, 'Hashtag')
          assert.equal(object.tag.name, '#greeting')
          assert.equal(object.tag.href, 'https://example.com/tag/greeting')
        }
      )

      testType('note with array of Hashtag as tag',
        {
          type: 'Note',
          content: 'Hello, world! <a href="https://example.com/tag/greeting">#greeting</a> <a href="https://example.com/tag/global">#global</a>',
          tag: [
            {
              type: 'Hashtag',
              name: '#greeting',
              href: 'https://example.com/tag/greeting'
            },
            {
              type: 'Hashtag',
              name: '#global',
              href: 'https://example.com/tag/global'
            }
          ]
        },
        (object) => {
          assert.ok(Array.isArray(object.tag))
          assert.strictEqual(object.tag.length, 2)
          assert.equal(typeof object.tag[0], 'object')
          assert.equal(object.tag[0].type, 'Hashtag')
          assert.equal(object.tag[0].name, '#greeting')
          assert.equal(object.tag[0].href, 'https://example.com/tag/greeting')
          assert.equal(typeof object.tag[1], 'object')
          assert.equal(object.tag[1].type, 'Hashtag')
          assert.equal(object.tag[1].name, '#global')
          assert.equal(object.tag[1].href, 'https://example.com/tag/global')
        })

      testType('note with Mention as tag',
        () => {
          return {
            type: 'Note',
            content: `Hello, <a href="${actor2.id}">${actor2.preferredUsername}</a>`,
            tag: {
              type: 'Mention',
              name: actor2.preferredUsername,
              href: actor2.id
            }
          }
        },
        (object) => {
          assert.equal(typeof object.tag, 'object')
          assert.equal(object.tag.type, 'Mention')
          assert.equal(object.tag.name, actor2.preferredUsername)
          assert.equal(object.tag.href, actor2.id)
        }
      )

      testType('note with array of Mention as tag',
        () => {
          return {
            type: 'Note',
            content: `Hello, <a href="${actor2.id}>${actor2.preferredUsername}</a>` + ` and <a href="${actor3.id}>${actor3.preferredUsername}</a>`,
            tag: [
              {
                type: 'Mention',
                name: actor2.preferredUsername,
                href: actor2.id
              },
              {
                type: 'Mention',
                name: actor3.preferredUsername,
                href: actor3.id
              }
            ]
          }
        },
        (object) => {
          assert.ok(Array.isArray(object.tag))
          assert.strictEqual(object.tag.length, 2)
          assert.equal(typeof object.tag[0], 'object')
          assert.equal(object.tag[0].type, 'Mention')
          assert.equal(object.tag[0].name, actor2.preferredUsername)
          assert.equal(object.tag[0].href, actor2.id)
          assert.equal(typeof object.tag[1], 'object')
          assert.equal(object.tag[1].type, 'Mention')
          assert.equal(object.tag[1].name, actor3.preferredUsername)
          assert.equal(object.tag[1].href, actor3.id)
        })
    })

    describe('Like uncached object', () => {
      const username = 'uncachedlikepeer'
      let actor
      let token
      let remoteActor

      before(async () => {
        [actor, token] = await registerActor()
        remoteActor = await makePeerActor(username)
      })

      it('fetches an uncached remote note, adds it to liked, and delivers the Like', async () => {
        const noteId = nockFormat({ username, type: 'Note', num: 1, domain: PEER_DOMAIN })
        assert.strictEqual(getRequestHeaders(noteId), undefined)
        const like = await doActivity(actor, token, {
          to: [remoteActor.id],
          cc: [PUBLIC],
          type: 'Like',
          object: noteId
        })
        assert.ok(getRequestHeaders(noteId))
        assert.ok(await isInStream(actor.liked, noteId, token))
        await settle()
        const body = getBody(remoteActor.inbox)
        assert.ok(body)
        const delivered = JSON.parse(body)
        assert.strictEqual(delivered.id, like.id)
        assert.strictEqual(delivered.type, 'Like')
        assert.strictEqual(idOf(delivered.actor), actor.id)
        assert.strictEqual(idOf(delivered.object), noteId)
      })

      it('adds a signed remote Like to the local note likes collection', async () => {
        const create = await doActivity(actor, token, {
          to: [PUBLIC],
          type: 'Create',
          object: {
            type: 'Note',
            contentMap: { en: 'Hello, World!' }
          }
        })
        await settle()
        const like = {
          id: nockFormat({ username, type: 'Like', num: 1, domain: PEER_DOMAIN }),
          type: 'Like',
          to: [actor.id],
          cc: [PUBLIC],
          object: create.object.id
        }
        const res = await deliverPeer(username, actor.inbox, like)
        assert.strictEqual(res.status, 202, res.text)
        assert.ok(await isInStream(create.object.likes, like, token))
      })
    })

    describe('Stats headers', () => {
      const username = 'statspeer'
      let actor
      let token
      let remoteActivity

      const assertStats = (res) => {
        const header = res.headers['server-timing']
        assert.ok(header)
        const timing = parseTiming(header)
        for (const metric of ['db', 'http']) {
          assert.ok(timing[metric])
          for (const param of ['dur', 'count']) {
            assert.ok(timing[metric][param], `Missing ${metric}.${param}`)
            timing[metric][param] = Number(timing[metric][param])
            assert.ok(
              Number.isFinite(timing[metric][param]) && timing[metric][param] >= 0,
              `Invalid ${metric}.${param}`
            )
          }
          assert.ok(Number.isSafeInteger(timing[metric].count))
        }
        assert.ok(timing.db.count > 0)
        return timing
      }

      before(async () => {
        [actor, token] = await registerActor()
        remoteActivity = {
          id: nockFormat({ username, type: 'Activity', num: 1, domain: PEER_DOMAIN }),
          type: 'IntransitiveActivity',
          to: actor.id
        }
        const res = await deliverPeer(username, actor.inbox, remoteActivity)
        assert.strictEqual(res.status, 202, res.text)
      })

      it('GET actor returns numeric stats', async () => {
        const res = await request.get(localPath(actor.id))
          .set('Accept', AS2)
          .expect(200)
        assertStats(res)
      })

      it('GET inbox page containing a remote activity returns numeric stats', async () => {
        const inbox = await getObject(actor.inbox, token)
        const res = await request.get(localPath(idOf(inbox.first)))
          .set('Accept', AS2)
          .set('Authorization', `Bearer ${token}`)
          .expect(200)
        assert.ok(res.body.orderedItems.some(item => item.id === remoteActivity.id))
        assertStats(res)
      })

      it('counts a mocked remote fetch and resets HTTP stats for the cached request', async () => {
        const noteId = nockFormat({ username, type: 'Note', num: 1, domain: PEER_DOMAIN })
        assert.strictEqual(getRequestHeaders(noteId), undefined)
        const res = await request.post(localPath(actor.endpoints.proxyUrl))
          .type('form')
          .set('Authorization', `Bearer ${token}`)
          .send({ id: noteId })
          .expect(200)
        assert.ok(getRequestHeaders(noteId))
        assert.strictEqual(res.body.id, noteId)
        assert.ok(assertStats(res).http.count > 0)

        const cached = await request.post(localPath(actor.endpoints.proxyUrl))
          .type('form')
          .set('Authorization', `Bearer ${token}`)
          .send({ id: noteId })
          .expect(200)
        assert.strictEqual(cached.body.id, noteId)
        const timing = assertStats(cached)
        assert.strictEqual(timing.http.count, 0)
        assert.strictEqual(timing.http.dur, 0)
      })
    })

    describe('HTTP Signature with fragment in ID', () => {
      const username = 'signaturepeer'
      let actor
      let clientActivity

      before(async () => {
        [actor] = await registerActor()
        const clientActor = await makePeerActor(username)
        clientActivity = {
          id: nockFormat({ username, type: 'Create', num: 1, domain: PEER_DOMAIN }),
          actor: {
            id: clientActor.id,
            type: clientActor.type,
            preferredUsername: clientActor.preferredUsername
          },
          type: 'Create',
          to: [actor.id],
          object: {
            id: nockFormat({ username, type: 'Note', num: 1, domain: PEER_DOMAIN }),
            type: 'Note',
            contentMap: {
              en: 'Hello, World!'
            },
            published: '2023-09-20T00:00:00Z'
          }
        }
      })

      it('Can send a signed request', async () => {
        const res = await deliverPeer(username, actor.inbox, clientActivity, { fragment: true })
        assert.ok(
          res.status >= 200 && res.status < 300,
          `Bad status ${res.status} for delivery to ${actor.inbox}: ${res.text}`
        )
      })
    })

    describe('HTTP Signature with key rotation', () => {
      const username = 'rotationpeer'
      let actor
      let clientActivity1
      let clientActivity2

      before(async () => {
        [actor] = await registerActor()
        const clientActor = await makePeerActor(username)
        const activity = (num) => ({
          id: nockFormat({ username, type: 'Create', num, domain: PEER_DOMAIN }),
          actor: {
            id: clientActor.id,
            type: clientActor.type,
            preferredUsername: clientActor.preferredUsername
          },
          type: 'Create',
          to: [actor.id],
          object: {
            id: nockFormat({ username, type: 'Note', num, domain: PEER_DOMAIN }),
            type: 'Note',
            contentMap: {
              en: 'Hello, World!'
            },
            published: num === 1 ? '2023-09-20T00:00:00Z' : '2023-09-20T00:00:01Z'
          }
        })
        clientActivity1 = activity(1)
        clientActivity2 = activity(2)
      })

      it('Can send a signed request', async () => {
        const res = await deliverPeer(username, actor.inbox, clientActivity1, { fragment: true })
        assert.ok(
          res.status >= 200 && res.status < 300,
          `Bad status ${res.status} for delivery to ${actor.inbox}: ${res.text}`
        )
      })

      it('Can send a signed request with a rotated key', async () => {
        await nockKeyRotate(username, PEER_DOMAIN)
        const res = await deliverPeer(username, actor.inbox, clientActivity2, { fragment: true })
        assert.ok(
          res.status >= 200 && res.status < 300,
          `Bad status ${res.status} for delivery to ${actor.inbox}: ${res.text}`
        )
      })
    })

    describe('Remote Create with unfetchable inReplyTo', () => {
      const username = 'createreplier'
      let actor
      let token
      let remoteActivity

      before(async () => {
        [actor, token] = await registerActor()
        const remoteActor = await makePeerActor(username)
        setActorStatus('missingparent', 404, PEER_DOMAIN)
        remoteActivity = {
          id: nockFormat({ username, type: 'Create', num: 1, domain: PEER_DOMAIN }),
          type: 'Create',
          actor: remoteActor.id,
          to: [actor.id],
          object: {
            id: nockFormat({ username, type: 'Note', num: 1, domain: PEER_DOMAIN }),
            type: 'Note',
            attributedTo: remoteActor.id,
            contentMap: {
              en: 'A reply to a note that cannot be fetched'
            },
            inReplyTo: nockFormat({ username: 'missingparent', type: 'Note', num: 1, domain: PEER_DOMAIN }),
            published: '2023-09-20T00:00:00Z'
          }
        }
      })

      after(() => {
        clearActorStatus('missingparent', PEER_DOMAIN)
      })

      it('can deliver a reply to an unfetchable note', async () => {
        const inbox = actor.inbox
        const res = await deliverPeer(username, inbox, remoteActivity, { fragment: true })
        assert.ok(
          res.status >= 200 && res.status < 300,
          `Bad status ${res.status} for delivery to ${inbox}: ${res.text}`
        )
      })

      it("appears in the addressee's inbox", async () => {
        assert(await isInStream(actor.inbox, remoteActivity, token))
      })
    })

    describe('Remote Update of a reply signs the inReplyTo fetch as the recipient', () => {
      const username = 'updatereplier'
      let actor
      let parentNote
      let remoteActivity

      before(async () => {
        [actor] = await registerActor()
        const remoteActor = await makePeerActor(username)
        parentNote = {
          id: nockFormat({ username, type: 'Note', num: 1, domain: PEER_DOMAIN })
        }
        remoteActivity = {
          id: nockFormat({ username, type: 'Update', num: 1, domain: PEER_DOMAIN }),
          type: 'Update',
          actor: remoteActor.id,
          to: [actor.id],
          object: {
            id: nockFormat({ username, type: 'Note', num: 2, domain: PEER_DOMAIN }),
            type: 'Note',
            attributedTo: remoteActor.id,
            contentMap: {
              en: 'An updated reply'
            },
            inReplyTo: parentNote.id,
            published: '2023-09-20T00:00:00Z',
            updated: '2023-09-21T00:00:00Z'
          }
        }
      })

      it('can deliver an Update of a reply', async () => {
        const inbox = actor.inbox
        const res = await deliverPeer(username, inbox, remoteActivity, { fragment: true })
        assert.ok(
          res.status >= 200 && res.status < 300,
          `Bad status ${res.status} for delivery to ${inbox}: ${res.text}`
        )
      })

      it('fetches the parent note from the peer', async () => {
        assert.ok(getRequestHeaders(parentNote.id))
      })

      it("signs the parent fetch with the recipient's key", async () => {
        const expected =
          typeof actor.publicKey === 'string'
            ? actor.publicKey
            : actor.publicKey.id
        const header = getRequestHeaders(parentNote.id)?.signature
        assert.ok(header, 'No Signature header on parent fetch')
        const match = /keyId="([^"]+)"/.exec(header)
        assert.ok(match, `No keyId in Signature header ${header}`)
        assert.strictEqual(match[1], expected)
      })
    })

    describe('Remote Update with unfetchable inReplyTo', () => {
      const username = 'missingupdatereplier'
      let actor
      let token
      let remoteActivity

      before(async () => {
        [actor, token] = await registerActor()
        const remoteActor = await makePeerActor(username)
        setActorStatus('missingparent', 404, PEER_DOMAIN)
        remoteActivity = {
          id: nockFormat({ username, type: 'Update', num: 1, domain: PEER_DOMAIN }),
          type: 'Update',
          actor: remoteActor.id,
          to: [actor.id],
          object: {
            id: nockFormat({ username, type: 'Note', num: 1, domain: PEER_DOMAIN }),
            type: 'Note',
            attributedTo: remoteActor.id,
            contentMap: {
              en: 'An updated reply to a note that cannot be fetched'
            },
            inReplyTo: nockFormat({ username: 'missingparent', type: 'Note', num: 3, domain: PEER_DOMAIN }),
            published: '2023-09-20T00:00:00Z',
            updated: '2023-09-21T00:00:00Z'
          }
        }
      })

      after(() => {
        clearActorStatus('missingparent', PEER_DOMAIN)
      })

      it('can deliver an Update of a reply to an unfetchable note', async () => {
        const inbox = actor.inbox
        const res = await deliverPeer(username, inbox, remoteActivity, { fragment: true })
        assert.ok(
          res.status >= 200 && res.status < 300,
          `Bad status ${res.status} for delivery to ${inbox}: ${res.text}`
        )
      })

      it("appears in the addressee's inbox", async () => {
        assert(await isInStream(actor.inbox, remoteActivity, token))
      })
    })

    describe('Remote Update of a reply to a local note', () => {
      const username = 'localreplier'
      let actor
      let token
      let createNote
      let remoteNote
      let remoteActivity

      before(async () => {
        [actor, token] = await registerActor()
        createNote = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Create',
          object: {
            type: 'Note',
            contentMap: {
              en: 'A public note that will get a remote reply'
            }
          }
        })
        const remoteActor = await makePeerActor(username)
        remoteNote = {
          id: nockFormat({ username, type: 'Note', num: 1, domain: PEER_DOMAIN }),
          type: 'Note',
          attributedTo: remoteActor.id,
          to: [actor.id, PUBLIC],
          contentMap: {
            en: 'An updated reply to a local note'
          },
          inReplyTo: createNote.object.id,
          published: '2023-09-20T00:00:00Z',
          updated: '2023-09-21T00:00:00Z'
        }
        remoteActivity = {
          id: nockFormat({ username, type: 'Update', num: 1, domain: PEER_DOMAIN }),
          type: 'Update',
          actor: remoteActor.id,
          to: [actor.id],
          object: remoteNote
        }
      })

      it('can deliver an Update of a reply to a local note', async () => {
        const inbox = actor.inbox
        const res = await deliverPeer(username, inbox, remoteActivity, { fragment: true })
        assert.ok(
          res.status >= 200 && res.status < 300,
          `Bad status ${res.status} for delivery to ${inbox}: ${res.text}`
        )
      })

      it("appears in the local note's replies collection", async () => {
        assert(await isInStream(createNote.object.replies, remoteNote.id, token))
      })
    })

    describe('Remote Undo Like Activity', () => {
      const username = 'undolikepeer'
      let actor1
      let token1
      let createNote
      let like

      before(async () => {
        [actor1, token1] = await registerActor()
        const remoteActor = await makePeerActor(username)
        createNote = await doActivity(actor1, token1, {
          '@context': AS2_CONTEXT,
          to: [PUBLIC],
          type: 'Create',
          object: {
            type: 'Note',
            contentMap: { en: 'Hello, world!' }
          }
        })
        await settle()
        like = {
          id: nockFormat({ username, type: 'Like', num: 1, domain: PEER_DOMAIN }),
          type: 'Like',
          actor: remoteActor.id,
          to: [PUBLIC, actor1.id],
          object: createNote.object.id
        }
        const liked = await deliverPeer(username, actor1.inbox, like)
        assert.strictEqual(liked.status, 202, liked.text)
        assert(await isInStream(createNote.object.likes, like, token1))
        const likes = await getObject(createNote.object.likes.id, token1)
        assert.strictEqual(likes.totalItems, 1)
        const undone = await deliverPeer(username, actor1.inbox, {
          id: nockFormat({ username, type: 'Undo', num: 1, domain: PEER_DOMAIN }),
          type: 'Undo',
          to: [PUBLIC, actor1.id],
          object: like
        })
        assert.strictEqual(undone.status, 202, undone.text)
      })

      it('activity is not in object likes stream', async () => {
        assert(!(await isInStream(createNote.object.likes, like, token1)))
      })

      it('object likes count is correct', async () => {
        const likes = await getObject(createNote.object.likes.id, token1)
        assert.strictEqual(likes.totalItems, 0)
      })
    })

    describe('Remote Undo Announce Activity', () => {
      const username = 'undoannouncepeer'
      let actor1
      let token1
      let createNote
      let share

      before(async () => {
        [actor1, token1] = await registerActor()
        const remoteActor = await makePeerActor(username)
        createNote = await doActivity(actor1, token1, {
          '@context': AS2_CONTEXT,
          to: [PUBLIC],
          type: 'Create',
          object: {
            type: 'Note',
            contentMap: { en: 'Hello, world!' }
          }
        })
        await settle()
        share = {
          id: nockFormat({ username, type: 'Announce', num: 1, domain: PEER_DOMAIN }),
          type: 'Announce',
          actor: remoteActor.id,
          to: [PUBLIC, actor1.id],
          object: createNote.object.id
        }
        const shared = await deliverPeer(username, actor1.inbox, share)
        assert.strictEqual(shared.status, 202, shared.text)
        assert(await isInStream(createNote.object.shares, share, token1))
        const shares = await getObject(createNote.object.shares.id, token1)
        assert.strictEqual(shares.totalItems, 1)
        const undone = await deliverPeer(username, actor1.inbox, {
          id: nockFormat({ username, type: 'Undo', num: 1, domain: PEER_DOMAIN }),
          type: 'Undo',
          to: [PUBLIC, actor1.id],
          object: share
        })
        assert.strictEqual(undone.status, 202, undone.text)
      })

      it('activity is not in object shares stream', async () => {
        assert(!(await isInStream(createNote.object.shares, share, token1)))
      })

      it('object shares count is correct', async () => {
        const shares = await getObject(createNote.object.shares.id, token1)
        assert.strictEqual(shares.totalItems, 0)
      })
    })

    describe('Blocklist file', () => {
      const blockedDomain = 'blocked.example'
      const unblockedDomain = 'unblocked.example'
      let fixture
      let csvDir
      let actor
      let token
      let created

      before(async () => {
        nockSetup(blockedDomain)
        nockSetup(unblockedDomain)
        csvDir = await fs.promises.mkdtemp(path.join(tmpdir(), 'onepage-pub-blocklist-'))
        const blocklist = path.join(csvDir, 'blocklist.csv')
        await fs.promises.writeFile(blocklist, `${blockedDomain},suspend\n`)
        fixture = await makeLocalApp({ OPP_BLOCK_LIST: blocklist })
        const username = 'blocklistowner'
        const password = 'blocklistpassword'
        const registration = await fixture.request.post('/register')
          .type('form')
          .send({ username, password, confirmation: password })
          .expect(200)
        token = registration.text.match(/<span class="token">(.*?)<\/span>/)[1]
        const actorId = await actorIdOf(`${username}@${LOCAL_HOST}`, {
          fetch: makeSupertestFetch(fixture.request, LOCAL_ORIGIN)
        })
        assert.strictEqual(typeof actorId, 'string', `Could not discover actor for ${username}`)
        const profile = await fixture.request.get(localPath(actorId))
          .set('Accept', AS2)
          .expect(200)
        actor = profile.body
        const activity = await fixture.request.post(new URL(actor.outbox).pathname)
          .set('Content-Type', AS2)
          .set('Authorization', `Bearer ${token}`)
          .send({
            to: [PUBLIC],
            type: 'Create',
            object: {
              type: 'Note',
              contentMap: {
                en: 'Hello, World!'
              }
            }
          })
          .expect(201)
        created = activity.body
      })

      after(async () => {
        try {
          if (fixture) await fixture.close()
        } finally {
          if (csvDir) await fs.promises.rm(csvDir, { recursive: true, force: true })
        }
      })

      const incomingActivity = (username, domain) => ({
        id: nockFormat({ username, type: 'Create', num: 1, domain }),
        type: 'Create',
        actor: nockFormat({ username, domain }),
        to: [actor.id],
        object: {
          id: nockFormat({ username, type: 'Note', num: 1, domain }),
          type: 'Note',
          attributedTo: nockFormat({ username, domain }),
          contentMap: {
            en: `Hello, ${actor.name}!`
          }
        }
      })

      const inboxItems = async () => {
        const inbox = await fixture.request.get(new URL(actor.inbox).pathname)
          .set('Authorization', `Bearer ${token}`)
          .expect(200)
        const pageUrl = new URL(idOf(inbox.body.first))
        const page = await fixture.request.get(pageUrl.pathname + pageUrl.search)
          .set('Authorization', `Bearer ${token}`)
          .expect(200)
        assert.ok(Array.isArray(page.body.orderedItems))
        return page.body.orderedItems
      }

      it('can receive from unblocked', async () => {
        const username = 'unblockedreader'
        const activity = incomingActivity(username, unblockedDomain)
        const res = await deliverPeer(username, actor.inbox, activity, {
          domain: unblockedDomain,
          client: fixture.request,
          fragment: true
        })
        assert.strictEqual(res.status, 202, res.text)
        const items = await inboxItems()
        assert.ok(items.some(item => idOf(item) === activity.id))
      })

      it('cannot receive from blocked', async () => {
        const username = 'blockedreader'
        const activity = incomingActivity(username, blockedDomain)
        const res = await deliverPeer(username, actor.inbox, activity, {
          domain: blockedDomain,
          client: fixture.request,
          fragment: true
        })
        assert.strictEqual(res.status, 403, res.text)
        const items = await inboxItems()
        assert.ok(!items.some(item => idOf(item) === activity.id))
      })

      it('will accept read from unblocked', async () => {
        const res = await requestPeerRead('unblockedreader', created.object.id, {
          domain: unblockedDomain,
          client: fixture.request
        })
        assert.strictEqual(res.status, 200, res.text)
        assert.strictEqual(res.body.id, created.object.id)
      })

      it('will not accept read from blocked', async () => {
        const res = await requestPeerRead('blockedreader', created.object.id, {
          domain: blockedDomain,
          client: fixture.request
        })
        assert.ok([401, 403].includes(res.status), `Unexpected status ${res.status}: ${res.text}`)
      })
    })

    describe('Reading local objects expands remote references selectively', () => {
      const username = 'expansionreader'
      let actor
      let token
      let remoteReader
      let remoteInReplyTo
      let remoteItem
      let localItem
      let collectionPage
      let note

      before(async () => {
        [actor, token] = await registerActor()
        remoteReader = await makePeerActor(username)
        remoteInReplyTo = await makePeerObject(username, 'Note', 1)
        remoteItem = await makePeerObject(username, 'Note', 2)
        localItem = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Create',
          object: {
            type: 'Note',
            inReplyTo: remoteInReplyTo.id,
            contentMap: {
              en: 'A local collection item'
            }
          }
        })
        collectionPage = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Create',
          object: {
            type: 'OrderedCollectionPage',
            orderedItems: [
              localItem.object.id,
              remoteItem.id
            ],
            nameMap: {
              en: 'Collection page with local and remote references'
            }
          }
        })
        note = await doActivity(actor, token, {
          '@context': AS2_CONTEXT,
          to: PUBLIC,
          type: 'Create',
          object: {
            type: 'Note',
            inReplyTo: remoteInReplyTo.id,
            contentMap: {
              en: 'A local note with a remote parent'
            }
          }
        })
      })

      const getObjectAsRemoteReader = async (id) => {
        const res = await requestPeerRead(remoteReader.preferredUsername, id, { fragment: true })
        assert.strictEqual(res.status, 200, res.text)
        return res.body
      }

      describe('Collection items', () => {
        it('expands local items but not remote items for a remote subject', async () => {
          const object = await getObjectAsRemoteReader(collectionPage.object.id)
          assert.strictEqual(object.id, collectionPage.object.id)
          assert.strictEqual(object.type, 'OrderedCollectionPage')
          assert.ok(Array.isArray(object.orderedItems))
          assert.strictEqual(object.orderedItems.length, 2)
          assert.strictEqual(object.orderedItems[0].id, localItem.object.id)
          assert.strictEqual(
            object.orderedItems[0].contentMap.en,
            'A local collection item'
          )
          assert.strictEqual(object.orderedItems[0].inReplyTo, remoteInReplyTo.id)
          assert.strictEqual(object.orderedItems[1], remoteItem.id)
        })

        it('expands local items and remote items for a local subject', async () => {
          const object = await getObject(collectionPage.object.id, token)
          assert.strictEqual(object.id, collectionPage.object.id)
          assert.strictEqual(object.type, 'OrderedCollectionPage')
          assert.ok(Array.isArray(object.orderedItems))
          assert.strictEqual(object.orderedItems.length, 2)
          assert.strictEqual(object.orderedItems[0].id, localItem.object.id)
          assert.strictEqual(
            object.orderedItems[0].contentMap.en,
            'A local collection item'
          )
          assert.strictEqual(object.orderedItems[0].inReplyTo.id, remoteInReplyTo.id)
          assert.deepStrictEqual(object.orderedItems[0].inReplyTo, {
            id: remoteInReplyTo.id,
            type: 'Note'
          })
          assert.strictEqual(object.orderedItems[1].id, remoteItem.id)
          assert.strictEqual(object.orderedItems[1].type, 'Note')
          assert.strictEqual(
            idOf(object.orderedItems[1].attributedTo),
            idOf(remoteItem.attributedTo)
          )
        })
      })

      describe('Non-collection object properties', () => {
        it('does not expand remote properties for a remote subject', async () => {
          const object = await getObjectAsRemoteReader(note.object.id)
          assert.strictEqual(object.id, note.object.id)
          assert.strictEqual(object.type, 'Note')
          assert.strictEqual(
            object.contentMap.en,
            'A local note with a remote parent'
          )
          assert.strictEqual(object.inReplyTo, remoteInReplyTo.id)
        })

        it('expands remote properties for a local subject', async () => {
          const object = await getObject(note.object.id, token)
          assert.strictEqual(object.id, note.object.id)
          assert.strictEqual(object.type, 'Note')
          assert.strictEqual(
            object.contentMap.en,
            'A local note with a remote parent'
          )
          assert.strictEqual(object.inReplyTo.id, remoteInReplyTo.id)
          assert.deepStrictEqual(object.inReplyTo, {
            id: remoteInReplyTo.id,
            type: 'Note'
          })
        })
      })
    })
  })
})

describe('Application lifecycle', () => {
  const run = promisify(execFile)

  const getPort = async () => {
    const listener = net.createServer()
    await new Promise((resolve, reject) => {
      listener.once('error', reject)
      listener.listen(0, '127.0.0.1', resolve)
    })
    const { port } = listener.address()
    await new Promise((resolve, reject) => {
      listener.close((err) => err ? reject(err) : resolve())
    })
    return port
  }

  const makeLifecycleApp = async (props = {}) => {
    const port = await getPort()
    const listeners = new Map(
      ['SIGINT', 'SIGTERM', 'exit', 'unhandledRejection', 'uncaughtException']
        .map(event => [event, process.rawListeners(event)])
    )
    const fixture = await makeLocalApp({
      OPP_HOSTNAME: 'localhost',
      OPP_PORT: String(port),
      OPP_INVITE_CODE: '',
      OPP_BLOCK_LIST: '',
      ...props
    })
    return {
      ...fixture,
      port,
      close: async () => {
        try {
          await fixture.close()
        } finally {
          for (const [event, originalListeners] of listeners) {
            for (const listener of process.rawListeners(event)) {
              if (!originalListeners.includes(listener)) {
                process.removeListener(event, listener)
              }
            }
          }
        }
      }
    }
  }

  const checkApp = async (check, props = {}) => {
    const port = await getPort()
    const uploadDir = await fs.promises.mkdtemp(path.join(tmpdir(), 'onepage-pub-app-'))

    try {
      const { stdout } = await run(process.execPath, ['--input-type=module', '--eval', `
        import assert from 'node:assert'
        import request from 'supertest'
        import { makeApp } from './index.js'

        try {
          await (${check.toString()})(makeApp, request)
          console.log('APP_CHECK_COMPLETE')
        } catch (err) {
          console.error(err)
          process.exitCode = 1
        }
      `], {
        env: {
          ...process.env,
          OPP_DATABASE: ':memory:',
          OPP_HOSTNAME: 'localhost',
          OPP_PORT: String(port),
          OPP_ORIGIN: 'https://local.example',
          OPP_LOG_LEVEL: 'silent',
          OPP_INVITE_CODE: '',
          OPP_BLOCK_LIST: '',
          OPP_UPLOAD_DIR: uploadDir,
          ...props
        },
        timeout: 10000,
        killSignal: 'SIGKILL'
      })
      assert.ok(stdout.includes('APP_CHECK_COMPLETE'), 'The check must finish without exiting the process')
    } finally {
      await fs.promises.rm(uploadDir, { recursive: true, force: true })
    }
  }

  it('can import makeApp without starting a server or keeping the process alive', async () => {
    await checkApp(async (makeApp) => {
      assert.strictEqual(typeof makeApp, 'function')
    })
  })

  it('returns an initialized Express app with main and close methods for Supertest', async () => {
    const { app, request, close } = await makeLifecycleApp()
    try {
      assert.strictEqual(typeof app, 'function')
      assert.strictEqual(typeof app.use, 'function')
      assert.strictEqual(typeof app.main, 'function')
      assert.strictEqual(typeof app.close, 'function')
      const res = await request
        .get('/')
        .set('Accept', 'application/activity+json')
        .expect(200)
        .expect('Content-Type', /application\/activity\+json/)
      assert.strictEqual(res.body.id, 'https://local.example/')
      assert.strictEqual(res.body.type, 'Service')
      assert.ok(res.body.publicKey.publicKeyPem)
    } finally {
      await close()
    }
  })

  it('does not listen on the configured port before main is called', async () => {
    const { port, close } = await makeLifecycleApp()
    try {
      await assert.rejects(async () => {
        await supertest(`http://127.0.0.1:${port}`)
          .get('/')
          .timeout(2000)
      }, { message: /^ECONNREFUSED:/ })
    } finally {
      await close()
    }
  })

  it('main starts the HTTP listener for a configured origin and close stops it', async () => {
    const { app, port, close } = await makeLifecycleApp()
    const url = `http://127.0.0.1:${port}`
    try {
      await app.main()
      const res = await supertest(url)
        .get('/')
        .set('Accept', 'application/activity+json')
        .expect(200)
      assert.strictEqual(res.body.id, 'https://local.example/')
    } finally {
      await close()
    }
    await assert.rejects(async () => {
      await supertest(url).get('/').timeout(2000)
    }, { message: /^ECONNREFUSED:/ })
  })

  it('main starts the HTTPS listener when no origin is configured and close stops it', async () => {
    const { app, port, close } = await makeLifecycleApp({ OPP_ORIGIN: '' })
    const url = `https://127.0.0.1:${port}`
    try {
      await app.main()
      const res = await supertest(url)
        .get('/')
        .set('Accept', 'application/activity+json')
        .expect(200)
      assert.strictEqual(res.body.id, `https://localhost:${port}/`)
    } finally {
      await close()
    }
    await assert.rejects(async () => {
      await supertest(url).get('/').timeout(2000)
    }, { message: /^ECONNREFUSED:/ })
  })
})
