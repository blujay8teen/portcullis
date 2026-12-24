// Builds src/data/world.json: every country's code, name and region, plus an
// outline for the map. Run it again only when borders or names change.
import { readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { geoNaturalEarth1, geoPath } from 'd3-geo'
import { feature } from 'topojson-client'

const require = createRequire(import.meta.url)
const load = (p) => JSON.parse(readFileSync(require.resolve(p), 'utf8'))
const topo = load('world-atlas/countries-110m.json')
const list = load('world-countries/countries.json')
const names = new Intl.DisplayNames('en-AU', { type: 'region' })

const shapes = feature(topo, topo.objects.countries).features.filter((f) => f.id !== '010') // no Antarctica
const width = 1000
const projection = geoNaturalEarth1().fitWidth(width, { type: 'FeatureCollection', features: shapes })
const path = geoPath(projection).digits(1)
const height = Math.ceil(path.bounds({ type: 'FeatureCollection', features: shapes })[1][1])
const byNum = new Map(shapes.map((f) => [f.id, f]))
const byName = new Map(shapes.map((f) => [f.properties.name, f]))

const region = (c) => (c.region === 'Americas' ? (c.subregion === 'South America' ? 'South America' : 'North America') : c.region === 'Antarctic' ? 'Oceania' : c.region)
const countries = list
  .map((c) => {
    const f = byNum.get(c.ccn3) ?? (c.cca2 === 'XK' ? byName.get('Kosovo') : undefined)
    return { c: c.cca2, n: names.of(c.cca2), r: region(c), ...(f && { p: path(f) }) }
  })
  .sort((a, b) => a.n.localeCompare(b.n))
const used = new Set(countries.filter((c) => c.p).map((c) => c.p))
const rest = shapes.map((f) => path(f)).filter((p) => !used.has(p)) // disputed areas without a code
writeFileSync(new URL('../src/data/world.json', import.meta.url), JSON.stringify({ width, height, countries, rest }))
console.log(countries.length, 'countries,', used.size, 'with outlines,', rest.length, 'other areas, height', height)
