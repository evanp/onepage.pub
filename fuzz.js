import assert from 'node:assert/strict'
import { readdir, readFile, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { test } from 'node:test'
import { makeApp } from './index.js'

// npm run test:fuzz -- [directory or single .jsonld file]
const input = resolve(process.argv[2] ?? join(import.meta.dirname, '..', 'activitypub-fuzz-data'))

const activityTypes = new Set([
  'Activity', 'IntransitiveActivity', 'Accept', 'Add', 'Announce', 'Arrive',
  'Block', 'Create', 'Delete', 'Dislike', 'Flag', 'Follow', 'Ignore', 'Invite',
  'Join', 'Leave', 'Like', 'Listen', 'Move', 'Offer', 'Question', 'Read',
  'Reject', 'Remove', 'TentativeAccept', 'TentativeReject', 'Travel', 'Undo',
  'Update', 'View'
])

const addressKeys = ['to', 'cc', 'bto', 'bcc', 'audience']
const linkTypes = new Set(['Link', 'Mention', 'Hashtag'])
const references = [
  'actor', 'attachment', 'attributedTo', 'audience', 'cc', 'context', 'current',
  'describes', 'first', 'following', 'followers', 'generator', 'icon', 'image',
  'inbox', 'inReplyTo', 'instrument', 'items', 'last', 'liked', 'likes',
  'location', 'next', 'object', 'oneOf', 'anyOf', 'orderedItems', 'origin',
  'outbox', 'partOf', 'prev', 'preview', 'replies', 'result', 'shares',
  'subject', 'tag', 'target', 'to'
]

function isLink (value) {
  return [value?.type].flat().some(type => linkTypes.has(type))
}

async function filesFor (path) {
  if ((await stat(path)).isFile()) return [path]
  const files = (await readdir(path)).filter(name => name.endsWith('.jsonld')).sort()
  assert.ok(files.length, `No .jsonld files in ${path}`)
  return files.map(name => join(path, name))
}

async function exercise (data, models, check) {
  const { ActivityObject, Activity, Collection, RemoteActivity } = models
  const types = [data.type].flat()
  const activity = types.some(type => activityTypes.has(type))
  const collection = types.some(type => ['Collection', 'OrderedCollection'].includes(type))
  const page = types.some(type => ['CollectionPage', 'OrderedCollectionPage'].includes(type))
  const Model = activity ? Activity : (collection || page) ? Collection : ActivityObject
  const object = new Model(structuredClone(data))

  await check('json()', async () => assert.deepEqual(await object.json(), data))
  await check('id()', async () => assert.equal(await object.id(), data.id ?? data['@id']))
  await check('type()', async () => assert.deepEqual(await object.type(), data.type))
  await check('hasProp() and prop()', async () => {
    // Reading a missing property with prop() can trigger a remote fetch.
    assert.equal(await object.hasProp('id'), Object.hasOwn(data, 'id'))
    for (const [key, value] of Object.entries(data)) {
      assert.ok(await object.hasProp(key), key)
      assert.deepEqual(await object.prop(key), value, key)
    }
  })
  await check('isCollection()', async () => {
    assert.equal(await object.isCollection(), collection, `Expected ${collection} for ${types.join(', ')}`)
  })
  await check('isCollectionPage()', async () => {
    assert.equal(await object.isCollectionPage(), page, `Expected ${page} for ${types.join(', ')}`)
  })
  await check('isActivityType()', () => assert.equal(ActivityObject.isActivityType(data.type), activity))
  await check('guessOwner()', () => {
    assert.deepEqual(ActivityObject.guessOwner(data), data.attributedTo ?? data.actor ?? data.owner ?? null)
  })
  await check('guessAddressees()', () => {
    const addresses = addressKeys.flatMap(key => data[key] ?? [])
    assert.deepEqual(ActivityObject.guessAddressees(data), addresses)
  })
  await check('copyAddresseeProps()', async () => {
    const expected = {}
    for (const key of addressKeys) {
      const ids = new Set()
      for (const value of [data[key] ?? []].flat()) {
        if (isLink(value)) continue
        const id = typeof value === 'string' ? value : value?.id
        if (typeof id === 'string' && id.length > 0) ids.add(id)
      }
      if (ids.size > 0) expected[key] = [...ids]
    }
    const copy = {}
    await ActivityObject.copyAddresseeProps(copy, data)
    assert.deepEqual(copy, expected)
  })

  // Only objects without an ID can read missing optional fields without fetching.
  if (!data.id && !data['@id']) {
    await check('name()', async () => {
      const lang = Object.keys(data.nameMap ?? data.summaryMap ?? {})[0] ?? 'en'
      const expected = data.nameMap?.[lang] ?? data.name ?? data.summaryMap?.[lang] ?? data.summary
      assert.equal(await object.name(lang), expected)
    })
    await check('brief()', async () => {
      const brief = await object.brief()
      assert.deepEqual(brief.type, data.type)
      if (types.includes('Note')) {
        assert.deepEqual(brief.content, data.content)
        assert.deepEqual(brief.contentMap, data.contentMap)
      }
      if (collection && !page && data.first) {
        if (isLink(data.first)) {
          assert.equal(Object.hasOwn(brief, 'first'), false, 'Expected a Link-valued first to be omitted')
        } else {
          assert.equal(brief.first, data.first.id ?? data.first, 'Incorrect first page reference')
        }
      }
    })
  }

  if (activity) {
    await check('Activity.needsExpandedObject()', async () => {
      const expected = types.some(type => ['Create', 'Update', 'Accept', 'Reject', 'Announce'].includes(type))
      assert.equal(await object.needsExpandedObject(), expected)
    })
    await check('RemoteActivity.firstOf()', async () => {
      const remote = new RemoteActivity(structuredClone(data))
      const keys = ['actor', 'attributedTo', 'type']
      const key = keys.find(key => Object.hasOwn(data, key))
      assert.deepEqual(await remote.firstOf(keys), [key, data[key]])
    })
  }

  await check('compressed()', async () => {
    const compressed = await object.compressed()
    const toRef = value => value?.id ?? value?.['@id'] ?? value
    for (const key of references) {
      if (!Object.hasOwn(data, key)) continue
      const value = data[key]
      const expected = Array.isArray(value) ? value.map(toRef) : toRef(value)
      assert.deepEqual(compressed[key], expected, `Expected embedded objects with IDs in ${key} to become ID strings`)
    }
  })
}

test('ActivityPub fuzz data', async t => {
  const files = await filesFor(input)
  const fetch = t.mock.method(globalThis, 'fetch', () => {
    throw new Error('Unexpected remote fetch')
  })
  const app = await makeApp({
    OPP_ORIGIN: 'https://local.example',
    OPP_DATABASE: ':memory:',
    OPP_UPLOAD_DIR: tmpdir(),
    OPP_LOG_LEVEL: 'silent'
  })
  t.after(() => app.close())

  const results = new Map()
  const failed = new Set()
  for (const file of files) {
    const check = async (method, run) => {
      if (!results.has(method)) results.set(method, { total: 0, failures: new Map() })
      const result = results.get(method)
      result.total++
      try {
        await run()
      } catch (err) {
        failed.add(file)
        const kind = err instanceof assert.AssertionError ? 'mismatches' : 'exceptions'
        if (!result.failures.has(kind)) {
          const message = String(err.message ?? err).split('\n')[0].slice(0, 150)
          result.failures.set(kind, { count: 0, example: `${basename(file)} — ${message}` })
        }
        result.failures.get(kind).count++
      }
    }
    await check('load and construct', async () => {
      const data = JSON.parse(await readFile(file, 'utf8'))
      assert.ok(data?.type, 'Missing type')
      await exercise(data, app.models, check)
    })
  }

  t.diagnostic(`${files.length} files, ${failed.size} with failures, ${fetch.mock.callCount()} remote fetch attempts`)
  for (const [method, { total, failures }] of results) {
    t.diagnostic(`${method} — ${total} checked`)
    for (const [kind, { count, example }] of failures) {
      t.diagnostic(`  ${kind} — ${count} — ${example}`)
    }
  }
  assert.equal(fetch.mock.callCount(), 0, 'Unexpected remote fetches')
  assert.equal(failed.size, 0, 'Some fixtures failed')
})
