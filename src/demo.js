// Sample data for the demo login. Made up, never read from or written to the real data.
// It's built from the date alone (same seed for each day), so the history stays the same from day to day
// and the last months always end today.

function rng(seed) {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) { h ^= seed.charCodeAt(i); h = Math.imul(h, 16777619); }
  return () => { h += 0x6D2B79F5; let t = h; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
const pad = n => String(n).padStart(2, '0');
const iso = d => `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;

// Cards: the same kinds Aaron uses, with made-up last digits
const VISA = 'PayPay Credit (Visa •4021)', MC = 'PayPay Credit (Mastercard •7730)', AUC = 'au PAY Credit Card (•3317)';
const SMBC = 'SMBC', SUICA = 'Suica', PAYPAY = 'PayPay', FAMI = 'FamiPay', AUPAY = 'au PAY', SBUX = 'Starbucks Card', CASH = 'Cash';

const LUNCH = [
  ['松屋', 650, 890, [PAYPAY, AUPAY]], ['Yoshinoya', 548, 798, [PAYPAY, SUICA]], ['Ootoya', 1090, 1490, [VISA]],
  ['Marugame Seimen', 590, 890, [SUICA, PAYPAY]], ['CoCo Ichibanya', 980, 1280, [VISA, AUC]], ['Mos Burger', 780, 1100, [AUPAY]],
  ["McDonald's", 690, 950, [AUPAY, PAYPAY]], ['すき家', 500, 780, [PAYPAY]], ['Fuji Soba', 430, 690, [SUICA, CASH]], ['Subway', 690, 980, [VISA]],
];
const DINNER = [
  ['Saizeriya', 900, 1800, [PAYPAY, CASH]], ['Ichiran', 980, 1490, [VISA]], ['Sushiro', 1400, 3200, [VISA, MC]], ['Kura Sushi', 1300, 2900, [AUC]],
  ['Torikizoku', 2400, 3800, [VISA]], ['Gyoza no Ohsho', 1100, 1900, [PAYPAY]], ['Tenkaippin', 980, 1380, [CASH]], ['Gusto', 1100, 2200, [AUC]],
  ['KFC', 890, 1500, [AUPAY]], ['鼎泰丰', 2800, 4600, [MC]], ['Marugame Seimen', 690, 1100, [SUICA]],
];
const CONBINI = [['FamilyMart', FAMI], ['7-Eleven', SUICA], ['Lawson', PAYPAY], ['NewDays', SUICA]];
const SNACK = ['Onigiri and green tea', 'Coffee and a sandwich', 'Water 2L', 'Lunch bento', 'Ice cream', 'Karaage-kun', 'Milk tea and a pastry'];
const GROCER = [['Maruetsu', 2400, 6800, [VISA]], ['OK Store', 2200, 5900, [MC, CASH]], ['Seijo Ishii', 1800, 4200, [VISA]], ['Gyomu Super', 1500, 3800, [CASH, PAYPAY]]];
const HOUSE = [['マツキヨ', 680, 2400, [PAYPAY]], ['Daiso', 330, 1100, [PAYPAY, CASH]], ['Welcia', 600, 2100, [AUPAY]], ['Nitori', 1290, 5990, [VISA]], ['MUJI', 790, 2990, [MC]]];
const SHOP = [
  ['UNIQLO', 1990, 7990, [VISA]], ['GU', 1490, 3990, [PAYPAY]], ['Amazon', 980, 6800, [MC]], ['Loft', 660, 2800, [VISA]],
  ['Bic Camera', 1980, 14800, [AUC]], ['ABC-Mart', 5990, 9900, [VISA]], ['Kinokuniya', 990, 3200, [SUICA]], ['MUJI', 990, 3990, [MC]],
];
const FUN = [['TOHO Cinemas', 2000, 2000, [AUC], 'Movie'], ['Karaoke', 1400, 2600, [CASH], ''], ['Steam', 1200, 4800, [MC], 'Game'], ['teamLab Planets', 3800, 3800, [VISA], ''], ['Tokyo Dome City', 1800, 3600, [VISA], ''], ['Book Off', 330, 1800, [CASH], 'Manga']];
const TRIPS = [['中野駅 → 新宿駅', 168], ['中野駅 → 吉祥寺駅', 220], ['中野駅 → 東京駅', 230], ['中野駅 → 原宿駅', 208], ['中野駅 → 秋葉原駅', 230], ['中野駅 → 横浜駅', 660]];

export function demoData(nowMs = Date.now()) {
  const jst = new Date(nowMs + 9 * 3600e3);
  const today = iso(jst), nowHM = pad(jst.getUTCHours()) + ':' + pad(jst.getUTCMinutes());
  const start = new Date(Date.UTC(jst.getUTCFullYear(), jst.getUTCMonth() - 4, 1));
  const expenses = [];
  for (let d = new Date(start); iso(d) <= today; d.setUTCDate(d.getUTCDate() + 1)) {
    const date = iso(d), r = rng('kakeibo-demo:' + date), dow = d.getUTCDay(), weekend = dow === 0 || dow === 6;
    const day = [];
    const pick = a => a[Math.floor(r() * a.length)];
    const yen = (lo, hi, step = 10) => Math.round((lo + r() * (hi - lo)) / step) * step;
    const at = (h0, h1) => { const m = Math.floor((h0 + r() * (h1 - h0)) * 60); return pad(Math.floor(m / 60)) + ':' + pad(m % 60); };
    const add = (time, merchant, category, amount, method, note = '', extra = {}) => day.push({ time, merchant, category, amount, method, note, kind: 'expense', ...extra });
    const shop = (list, cat, t) => { const [m, lo, hi, ms, note] = pick(list); add(t, m, cat, yen(lo, hi), pick(ms), note || ''); };

    if (!weekend && r() < 0.85) { add(at(8.1, 8.9), '中野駅 → 渋谷駅', 'Transport', 208, SUICA, 'Train fare'); add(at(18.2, 20), '渋谷駅 → 中野駅', 'Transport', 208, SUICA, 'Train fare'); }
    if (r() < (weekend ? 0.25 : 0.42)) {
      if (r() < 0.6) add(at(8.5, 10.5), 'Starbucks', 'Eating out', yen(450, 720), SBUX, pick(['Tall latte', 'Matcha tea latte', 'Drip coffee and a scone', 'Seasonal Frappuccino']));
      else add(at(8.3, 10.5), 'Doutor', 'Eating out', yen(250, 520), PAYPAY, 'Coffee');
    }
    if (r() < (weekend ? 0.55 : 0.9)) shop(LUNCH, 'Eating out', at(11.8, 13.6));
    if (r() < 0.55) { const [m, meth] = pick(CONBINI); add(at(7.5, 22.5), m, 'Groceries', yen(140, 780), meth, pick(SNACK)); }
    if (r() < (weekend ? 0.55 : 0.28)) shop(DINNER, 'Eating out', at(18.5, 21.5));
    if (weekend && r() < 0.6) shop(GROCER, 'Groceries', at(15, 19)); else if (r() < 0.12) shop(GROCER, 'Groceries', at(19, 21.5));
    if (r() < 0.11) shop(HOUSE, 'Household supplies', at(12, 20.5));
    if (dow === 0 && r() < 0.8) add(at(10, 13), 'Coin laundry', 'Household supplies', 300 + (r() < 0.5 ? 300 : 0), CASH, 'Wash and dry');
    if (r() < (weekend ? 0.22 : 0.04)) shop(SHOP, 'Shopping', at(13, 20));
    if (weekend && r() < 0.24) shop(FUN, 'Entertainment', at(14, 21));
    if (weekend && r() < 0.5) { const [m, f] = pick(TRIPS); add(at(10, 14), m, 'Transport', f, SUICA, 'Train fare'); }
    if (r() < 0.025) add(at(22, 23.8), 'Uber', 'Transport', yen(1900, 3400), VISA, 'Late taxi home');
    if (d.getUTCDate() === 14 && r() < 0.9) add(at(11, 18), 'QB House', 'Other', 1350, CASH, 'Haircut');
    if (r() < 0.03) add(at(10, 17), 'Japan Post', 'Other', yen(140, 520), CASH, 'Postage');
    if (r() < 0.025) add(at(9.5, 17), 'Nakano Clinic', 'Health', yen(1500, 3200, 10), CASH, 'Clinic visit');
    if (r() < 0.04) add(at(19, 22), 'Sugi Pharmacy', 'Health', yen(780, 2200), PAYPAY, 'Cold medicine');
    // Top-ups: a bank transfer into a prepaid balance now and then
    if (d.getUTCDate() % 9 === 1) add(at(7.5, 8.2), 'Suica top-up', 'Transfer', 5000, SMBC, '', { kind: 'transfer', to: SUICA });
    if (d.getUTCDate() === 2 || d.getUTCDate() === 17) add(at(9, 21), 'PayPay top-up', 'Transfer', 10000, SMBC, '', { kind: 'transfer', to: PAYPAY });
    if (d.getUTCDate() === 5) add(at(9, 21), 'FamiPay top-up', 'Transfer', 3000, SMBC, '', { kind: 'transfer', to: FAMI });
    if (d.getUTCDate() === 20) add(at(9, 21), 'au PAY top-up', 'Transfer', 5000, AUC, '', { kind: 'transfer', to: AUPAY });
    if (d.getUTCDate() === 10 && r() < 0.6) add(at(9, 21), 'Starbucks top-up', 'Transfer', 3000, SMBC, '', { kind: 'transfer', to: SBUX });

    day.filter(e => date < today || e.time <= nowHM).sort((a, b) => a.time.localeCompare(b.time))
      .forEach((e, i) => expenses.push({ id: `d${date.replace(/-/g, '')}-${pad(i + 1)}`, date, ...e }));
  }
  const s = iso(start), on = n => iso(new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), n)));
  const nextMonth = iso(new Date(Date.UTC(jst.getUTCFullYear(), jst.getUTCMonth() + 1, 1))).slice(0, 7);
  const rule = (id, merchant, category, amount, day, method, note = '', estimate = false) => ({ id, merchant, category, amount, day, start: on(day), end: null, method, note, ...(estimate ? { estimate: true } : {}) });
  return {
    demo: true,
    currency: 'JPY', timezone: 'Asia/Tokyo',
    budget: { monthly: 140000, categories: { 'Eating out': 48000, Groceries: 30000, Transport: 10000, 'Household supplies': 7000, Entertainment: 12000, Shopping: 18000, Health: 5000, Other: 10000 }, rollover: { on: true, from: today.slice(0, 7) }, planned: [{ id: 'p-lens', name: 'Camera lens', amount: 32000, month: nextMonth, category: 'Shopping', note: '35mm f/1.8' }] },
    balances: { [SUICA]: { amount: 4820, at: today + ' 00:00' }, [PAYPAY]: { amount: 6350, at: today + ' 00:00' }, [FAMI]: { amount: 2180, at: today + ' 00:00' }, [AUPAY]: { amount: 3940, at: today + ' 00:00' }, [SBUX]: { amount: 1260, at: today + ' 00:00' } },
    recurring: [
      rule('r-rent', '家賃', 'Bills & utilities', 118000, 27, SMBC, 'Monthly rent'),
      rule('r-elec', '電気料', 'Bills & utilities', 6200, 23, SMBC, '', true),
      rule('r-gas', 'ガス', 'Bills & utilities', 3100, 26, VISA, '', true),
      rule('r-net', 'Home internet', 'Bills & utilities', 4950, 20, VISA, ''),
      rule('r-phone', 'povo', 'Bills & utilities', 2728, 15, AUC, 'Phone plan'),
      rule('r-gym', 'Anytime Fitness', 'Health', 7980, 1, MC, 'Gym'),
      rule('r-netflix', 'Netflix', 'Entertainment', 1590, 9, VISA, ''),
      rule('r-spotify', 'Spotify', 'Entertainment', 980, 3, MC, ''),
      rule('r-icloud', 'iCloud+', 'Other', 400, 12, AUC, '200 GB'),
    ],
    expenses,
    _start: s,
  };
}

export function demoText(nowMs) {
  const v = demoData(nowMs); delete v._start;
  const { expenses, ...head } = v;
  const top = JSON.stringify(head).slice(0, -1);
  return `// Kakeibo demo data. Sample entries only.\nwindow.KAKEIBO_DATA = ${top},\n"expenses": [\n${expenses.map(e => JSON.stringify(e)).join(',\n')}\n]};\n`;
}
