// One side of a manual-mode transfer, driven like a person would: the sender
// creates a share and an offer, the receiver pastes it and answers, the answer
// goes back, the receiver accepts and saves. The two processes exchange the
// offer and answer through files in a shared directory (the "copy and paste").
//
// usage: node peer.js <sender|receiver> <site url> <exchange dir> <file>
// env:   HANDOFF_DELAY_S  seconds the sender waits before pasting the answer
//
// Prints one line per milestone and exits 0 only when the outcome matches
// EXPECT (default "transfer"): "transfer" = file verified with the same SHA-256,
// "fail" = both sides show the direct-connection error.
const { chromium } = require('playwright');
const fs = require('fs');
const crypto = require('crypto');

const [role, url, xchg, file] = process.argv.slice(2);
const expect = process.env.EXPECT || 'transfer';
const delay = Number(process.env.HANDOFF_DELAY_S || 0);
const t0 = Date.now();
const log = (...a) => console.log(`${((Date.now() - t0) / 1000).toFixed(1)}s ${role}:`, ...a);
const errText = /could not be established/;

async function waitFile(name, ms) {
  const path = `${xchg}/${name}`;
  for (const end = Date.now() + ms; Date.now() < end; await new Promise(r => setTimeout(r, 200))) {
    if (fs.existsSync(path)) return fs.readFileSync(path, 'utf8');
  }
  throw new Error(`timed out waiting for ${name}`);
}

async function until(page, re, ms) {
  for (const end = Date.now() + ms; Date.now() < end; await page.waitForTimeout(500)) {
    const text = await page.innerText('#main');
    const m = text.match(re);
    if (m) return m[0];
  }
  return null;
}

function candidates(blob) {
  const raw = Buffer.from(blob.split('.')[1], 'base64url').toString('latin1');
  return (raw.match(/a=candidate:[^\r\n]*/g) || []).map(c => c.replace(/^a=candidate:\S+ \S+ /, ''));
}

async function sender(page) {
  await page.getByRole('button', { name: 'Send' }).click();
  await page.setInputFiles('input[type=file]', file);
  await page.getByRole('button', { name: 'Create share' }).click();
  await page.getByRole('button', { name: /Connect manually/ }).click();
  await page.waitForSelector('textarea[id^=offer-]', { timeout: 30000 });
  const offer = await page.inputValue('textarea[id^=offer-]');
  log('offer ready;', candidates(offer).join(' | ') || 'no candidates');
  fs.writeFileSync(`${xchg}/offer`, offer);
  const answer = await waitFile('answer', 120000);
  if (delay) {
    log(`handing the answer over takes ${delay}s`);
    await page.waitForTimeout(delay * 1000);
  }
  await page.fill('textarea[id^=answer-in-]', answer);
  await page.getByRole('button', { name: 'Connect' }).click();
  // Only the recipient rows count: the page header has no such words.
  const end = await until(page, new RegExp(`Recipients[\\s\\S]*(Verified|${errText.source})`), 120000);
  const outcome = end ? (errText.test(end) ? 'fail' : 'transfer') : 'stuck';
  log('outcome', outcome);
  fs.writeFileSync(`${xchg}/sender-outcome`, outcome);
  return outcome;
}

async function receiver(page) {
  await page.getByRole('button', { name: 'Receive' }).click();
  await page.getByRole('button', { name: /Manual connection/ }).click();
  await page.fill('#offer-in', await waitFile('offer', 120000));
  await page.getByRole('button', { name: 'Create answer' }).click();
  await page.waitForSelector('#answer-out', { timeout: 30000 });
  const answer = await page.inputValue('#answer-out');
  log('answer ready;', candidates(answer).join(' | ') || 'no candidates');
  fs.writeFileSync(`${xchg}/answer`, answer);
  // The receiver cannot see the sender's failure; stop when the sender reports one.
  for (let i = 0; i < 480; i++) {
    if (await page.getByRole('button', { name: /^Accept/ }).count()) break;
    if (fs.existsSync(`${xchg}/sender-outcome`)) {
      const o = fs.readFileSync(`${xchg}/sender-outcome`, 'utf8');
      if (o !== 'transfer') return o;
    }
    await page.waitForTimeout(500);
  }
  await page.getByRole('button', { name: /^Accept/ }).first().click();
  if (!(await until(page, /Files verified/, 600000))) return 'stuck';
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Save file' }).first().click(),
  ]);
  const got = `${xchg}/received`;
  await download.saveAs(got);
  const hash = p => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
  const same = hash(got) === hash(file);
  log(same ? 'file verified, SHA-256 matches' : 'SHA-256 MISMATCH');
  return same ? 'transfer' : 'mismatch';
}

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ acceptDownloads: true });
  // No save picker in headless mode: receive into memory and use "Save file".
  await ctx.addInitScript(() => {
    delete window.showSaveFilePicker;
    delete window.showDirectoryPicker;
  });
  const page = await ctx.newPage();
  page.on('pageerror', e => log('PAGE ERROR', e.message));
  await page.goto(url, { waitUntil: 'networkidle' });
  const outcome = role === 'sender' ? await sender(page) : await receiver(page);
  await browser.close();
  process.exit(outcome === expect ? 0 : 1);
})().catch(e => {
  log('error', e.message);
  process.exit(1);
});
