// Headless check: loads the page, runs the sample audit, scores it against ground truth,
// runs edge-case unit checks, and writes screenshots. Usage: node tests/run_test.js [outdir]
const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');
const root = path.resolve(__dirname, '..');
const out = process.argv[2] || path.join(root, 'tests', 'out');
fs.mkdirSync(out, { recursive: true });

(async () => {
  const browser = await chromium.launch();
  const errors = [];
  const requests = [];
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  page.on('pageerror', e => errors.push(String(e)));
  page.on('console', m => m.type() === 'error' && errors.push(m.text()));
  page.on('request', r => requests.push(r.url()));
  await page.goto('file://' + path.join(root, 'index.html'));
  await page.screenshot({ path: path.join(out, 'hero-desktop.png') });
  await page.click('#sample');
  await page.waitForSelector('#results:not([hidden])');
  await page.waitForFunction(() => document.querySelector('#tbody tr'));

  const labels = new Set(JSON.parse(fs.readFileSync(path.join(__dirname, 'sample_labels.json'), 'utf8')));
  const res = await page.evaluate(() => {
    const rows = FTA.parseCSV(window.FTA_SAMPLE);
    const map = FTA.detect(rows[0]);
    const R = FTA.analyze(rows.slice(1), map, 0.04);
    return {
      map, n: R.n, high: R.high, medium: R.medium, clusters: R.clusters.length, cost: R.riskyCost,
      share: R.riskyUsage / R.freeUsage, notes: R.notes, sig: R.sigCount,
      acc: R.A.map(a => [a.id, a.level, a.score, a.sig.map(s => s.k).join('+')]),
    };
  });
  let tp = 0, fp = 0, fn = 0;
  const fps = [], fns = [];
  for (const [id, level, score, sig] of res.acc) {
    const flagged = level !== 'low';
    if (flagged && labels.has(id)) tp++;
    else if (flagged) { fp++; fps.push([id, score, sig]); }
    else if (labels.has(id)) { fn++; fns.push([id, score, sig]); }
  }
  console.log(JSON.stringify({ map: res.map, n: res.n, high: res.high, medium: res.medium, clusters: res.clusters,
    cost: Math.round(res.cost), usageShare: res.share.toFixed(3), notes: res.notes, sig: res.sig,
    precision: (tp / (tp + fp)).toFixed(3), recall: (tp / (tp + fn)).toFixed(3) }, null, 1));
  console.log('FP sample', fps.slice(0, 12));
  console.log('FN sample', fns.slice(0, 12));

  const unit = await page.evaluate(() => {
    const ip = s => { const r = FTA.parseIP(s); return r && [r.v, r.key, r.net, r.priv]; };
    const t = s => new Date(FTA.parseTime(s)).toISOString();
    return {
      v4: ip('52.95.110.1'), v4port: ip('8.8.8.8:443'), xff: ip('8.8.4.4, 10.0.0.1'), mapped: ip('::ffff:1.2.3.4'),
      v6: ip('2001:db8::1'), v6b: ip('[2a02:1:2:3::5]:80'), priv: ip('10.1.2.3'), bad: ip('999.1.1.1'),
      aws: FTA.dcLabel(FTA.parseIP('52.95.110.1')), home: FTA.dcLabel(FTA.parseIP('81.2.69.142')),
      gmail: FTA.parseEmail('Ma.Rcus+Promo@GoogleMail.com').canon, stem: FTA.parseEmail('alexmorgan07@outlook.com').stem,
      pg: t('2026-11-18 06:56:59.123456+00'), epoch: t('1795000000'), iso: t('2026-11-18T06:56:59Z'),
      csv: FTA.parseCSV('a;b\n"x;1";"he said ""hi"""\r\n2;3\n'),
      detect: FTA.detect(['User ID', 'Email Address', 'Created At', 'Last Sign In IP', 'Credits Used', 'Plan']),
    };
  });
  console.log(JSON.stringify(unit));

  await page.screenshot({ path: path.join(out, 'report-desktop.png'), fullPage: true, clip: await page.locator('#results').boundingBox().then(b => ({ x: 0, y: b.y, width: 1280, height: Math.min(1400, b.height) })) });
  const phone = await browser.newPage({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1 });
  phone.on('pageerror', e => errors.push(String(e)));
  await phone.goto('file://' + path.join(root, 'index.html'));
  await phone.screenshot({ path: path.join(out, 'hero-phone.png') });
  await phone.click('#sample');
  await phone.waitForSelector('#results:not([hidden])');
  await phone.waitForTimeout(600);
  const overflow = await phone.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
  await phone.screenshot({ path: path.join(out, 'report-phone.png'), fullPage: true });
  await phone.emulateMedia({ colorScheme: 'dark' });
  await phone.screenshot({ path: path.join(out, 'report-phone-dark.png') });
  const external = requests.filter(u => !u.startsWith('file://'));
  console.log(JSON.stringify({ errors, external, phoneOverflow: overflow }));
  await browser.close();
  if (errors.length || external.length || overflow) process.exit(1);
})();
