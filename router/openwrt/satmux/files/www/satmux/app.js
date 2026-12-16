// Satmux Router web app. One page, hash routes, state from the router's JSON API
// (/cgi-bin/satmux-api). demo.js, when present, replaces the API with an in-browser one.
'use strict';

const API = window.satmuxDemo || {
	token: '',
	async get(path) {
		const r = await fetch('/cgi-bin/satmux-api/' + path, {credentials: 'same-origin', cache: 'no-store'});
		if (r.status === 401) return {signin: true};
		if (!r.ok) throw new Error((await r.text()) || r.statusText);
		const j = await r.json();
		if (j.token) API.token = j.token;
		return j;
	},
	async post(action, body) {
		const r = await fetch('/cgi-bin/satmux-api/' + action, {
			method: 'POST', credentials: 'same-origin',
			headers: {'Content-Type': 'application/json', 'X-Satmux-Token': API.token},
			body: JSON.stringify(body || {}),
		});
		const j = await r.json().catch(() => ({}));
		if (!r.ok) throw new Error(j.error || r.statusText);
		return j;
	},
};

let S = null;          // last state from the API
let scan = null;       // Wi-Fi scan results
let scanFor = '';      // the uplink they are for (wifi, wifi2)
let draft = {};        // form values being edited, per route
let errors = {};
let busy = false;
let landed = false;    // initial auto-land on #wifi when no uplink is up

// ---------- helpers ----------
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const macId = m => m.toLowerCase().replace(/:/g, '-');
const macFrom = id => id.replace(/-/g, ':');
const $ = sel => document.querySelector(sel);
function bytes(n) {
	if (n == null) return '—';
	const u = ['bytes', 'KB', 'MB', 'GB', 'TB'];
	let i = 0;
	while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
	return (i === 0 ? n : n < 10 ? n.toFixed(1) : Math.round(n)) + ' ' + u[i];
}
function rate(bps) {
	if (bps == null) return '—';
	if (!bps) return '0 kbps';
	if (bps < 1e6) return Math.max(1, Math.round(bps / 1e3)) + ' kbps';
	return (bps < 1e7 ? (bps / 1e6).toFixed(1) : Math.round(bps / 1e6)) + ' Mbps';
}
function since(ts) {
	const d = new Date(ts * 1000), now = new Date();
	const t = d.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'});
	return d.toDateString() === now.toDateString() ? 'Today, ' + t : d.toLocaleDateString([], {month: 'short', day: 'numeric'}) + ', ' + t;
}
function ip4(s) {
	const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s).trim());
	if (!m) return null;
	const p = m.slice(1).map(Number);
	return p.every(x => x <= 255) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : null;
}
function toast(msg) {
	document.querySelectorAll('.toast').forEach(t => t.remove());
	const t = document.createElement('div');
	t.className = 'toast'; t.setAttribute('role', 'status'); t.textContent = msg;
	document.body.appendChild(t);
	setTimeout(() => t.remove(), 2600);
}

// An action sheet in place of the browser's dialogs, which some browsers and embedded views block.
function ask(msg, ok, danger) {
	return new Promise(res => {
		const o = document.createElement('div');
		o.className = 'sheet';
		o.innerHTML = `<div class="sheetbox" role="alertdialog" aria-modal="true" aria-label="${esc(msg)}"><p>${esc(msg)}</p><button type="button" class="${danger ? 'danger' : ''}" data-r="1">${esc(ok)}</button><button type="button" data-r="0">Cancel</button></div>`;
		o.addEventListener('click', e => { const b = e.target.closest('[data-r]'); if (!b && e.target !== o) return; o.remove(); res(!!b && b.dataset.r === '1'); });
		document.body.appendChild(o);
		o.querySelector('[data-r="1"]').focus();
	});
}

function notice(title, msg) {
	return new Promise(res => {
		const o = document.createElement('div');
		o.className = 'sheet';
		o.innerHTML = `<div class="sheetbox" role="alertdialog" aria-modal="true" aria-label="${esc(title)}"><p><b>${esc(title)}</b><br><span class="tab" style="user-select:all">${esc(msg)}</span></p><button type="button" data-r="1">OK</button></div>`;
		o.addEventListener('click', e => { if (!e.target.closest('[data-r]')) return; o.remove(); res(true); });
		document.body.appendChild(o);
		o.querySelector('[data-r="1"]').focus();
	});
}

const I = {
	chev: '<svg class="chev" viewBox="0 0 8 14" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M1 1l6 6-6 6"/></svg>',
	back: '<svg width="12" height="20" viewBox="0 0 12 20" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 2L2 10l8 8"/></svg>',
	wifi: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M2.5 9a14 14 0 0119 0M5.8 12.5a9 9 0 0112.4 0M9.1 16a4.3 4.3 0 015.8 0"/><circle cx="12" cy="19.3" r="1.2" fill="currentColor" stroke="none"/></svg>',
	phone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M10.5 18.5h3" stroke-linecap="round"/></svg>',
	eth: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><path d="M5 6h14v9h-3v3H8v-3H5z"/><path d="M9 9v2M12 9v2M15 9v2" stroke-linecap="round"/></svg>',
	laptop: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20" stroke-linecap="round"/></svg>',
	tablet: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="2.5" width="14" height="19" rx="2"/><path d="M11 18.5h2" stroke-linecap="round"/></svg>',
	tv: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="12" rx="1.5"/><path d="M9 20h6" stroke-linecap="round"/></svg>',
	watch: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="7" y="6" width="10" height="12" rx="3"/><path d="M9 6V3h6v3M9 18v3h6v-3"/></svg>',
	other: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2" fill="currentColor"/></svg>',
	lock: '<svg width="11" height="13" viewBox="0 0 11 13" fill="currentColor" aria-hidden="true"><rect x="0" y="5.5" width="11" height="7.5" rx="1.5"/><path d="M2.5 5.5V4a3 3 0 016 0v1.5" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>',
	plane: '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M21 15.5v-2l-8-5V3.5a1.5 1.5 0 00-3 0V8.5l-8 5v2l8-2.5V18l-2 1.5V21l3.5-1 3.5 1v-1.5L13 18v-5z"/></svg>',
	check: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 12.5l5 5L20 6.5"/></svg>',
	shield: (color, ok) => `<svg width="52" height="52" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6l7-3z"/>${ok ? '<path d="M8.8 12.2l2.3 2.3 4.2-4.6" stroke-linecap="round"/>' : ''}</svg>`,
};
// Latency over the last hour: area under the line, faint grid at round values, labelled axis.
function latencyChart(series, H = 150) {
	const W = 340, L = 40, R = 8, T = 10, B = 22;
	const v = series.filter(x => x != null);
	if (v.length < 2) return '<div class="empty">Not enough data yet</div>';
	const step = 100, lo = Math.floor(Math.min(...v) / step) * step, hi = Math.max(lo + step, Math.ceil(Math.max(...v) / step) * step);
	const x = i => L + i / (series.length - 1) * (W - L - R), y = val => T + (hi - val) / (hi - lo) * (H - T - B);
	const k = colors(), c = C(), line = c.getPropertyValue('--line').trim();
	let g = '';
	for (let t = lo; t <= hi; t += step) g += `<line x1="${L}" x2="${W - R}" y1="${y(t).toFixed(1)}" y2="${y(t).toFixed(1)}" stroke="${line}" stroke-width="0.5"/><text x="${L - 6}" y="${(y(t) + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="${k.muted}">${t}</text>`;
	const pts = series.map((val, i) => val == null ? null : [x(i), y(val)]).filter(Boolean);
	const path = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
	const area = path + ` L${pts[pts.length - 1][0].toFixed(1)} ${H - B} L${pts[0][0].toFixed(1)} ${H - B} Z`;
	const last = pts[pts.length - 1];
	const labels = [[0, '60 min ago'], [series.length - 1, 'Now']].map(([i, t], j) => `<text x="${x(i).toFixed(1)}" y="${H - 6}" text-anchor="${j ? 'end' : 'start'}" font-size="11" fill="${k.muted}">${t}</text>`).join('');
	return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Latency over the last hour, between ${Math.round(Math.min(...v))} and ${Math.round(Math.max(...v))} milliseconds">${g}<path d="${area}" fill="${k.accent}" fill-opacity="0.12"/><path d="${path}" fill="none" stroke="${k.accent}" stroke-width="1.8" stroke-linejoin="round"/><circle cx="${last[0].toFixed(1)}" cy="${last[1].toFixed(1)}" r="3.5" fill="${k.accent}"/>${labels}</svg>`;
}
// waiting avoided today: round trips stream mode skipped, at the typical round trip
function saved(lat) {
	const secs = (S.stats.rtt_saved || 0) * ((lat && lat.typical_ms ? (lat.typical_ms[0] + lat.typical_ms[1]) / 2 : 600)) / 1000;
	return secs >= 3600 ? (secs / 3600).toFixed(1) + ' h' : secs >= 60 ? Math.round(secs / 60) + ' min' : Math.round(secs) + ' s';
}
// the link to the relay: links ready out of those wanted
const quality = g => !g.carriers ? 'Poor' : g.carriers * 4 >= g.wanted * 3 ? 'Good' : g.carriers * 4 >= g.wanted ? 'Fair' : 'Poor';
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const ms = n => n == null ? '—' : Math.round(n) + ' ms';
const ico = (svg, color) => `<span class="ico" style="background:${color}">${svg}</span>`;
const devIcon = k => `<span class="dev">${I[k] || I.other}</span>`;
const sw = (act, on, label, extra = '') => `<button class="sw" type="button" data-act="${act}" aria-pressed="${on ? 'true' : 'false'}" aria-label="${esc(label)}" ${extra}></button>`;
const toggleRow = (label, act, on, extra) => `<div class="row"><span>${esc(label)}</span>${sw(act, on, label, extra)}</div>`;
const linkRow = (label, href, value = '', sub = '') =>
	`<a class="row" href="${href}"><div class="left"><div><div class="name">${esc(label)}</div>${sub ? `<div class="sub">${esc(sub)}</div>` : ''}</div></div><span class="value">${value ? `<span class="v">${esc(value)}</span>` : ''}${I.chev}</span></a>`;
const valueRow = (label, value) => `<div class="row"><span>${esc(label)}</span><span class="value"><span class="v tab">${esc(value)}</span></span></div>`;
const back = (href, label) => `<div class="nav"><a href="${href}">${I.back}${esc(label)}</a></div>`;
const field = (label, key, value, opts = {}) =>
	`<div class="row field${errors[key] ? ' bad' : ''}"><label for="f-${key}">${esc(label)}</label><input id="f-${key}" data-field="${key}" type="${opts.type || 'text'}" value="${esc(value)}" ${opts.placeholder ? `placeholder="${esc(opts.placeholder)}"` : ''} autocomplete="off" autocapitalize="off" spellcheck="false" ${opts.inputmode ? `inputmode="${opts.inputmode}"` : ''}></div>`;
const errLine = keys => keys.filter(k => errors[k]).map(k => `<p class="err" role="alert">${esc(errors[k])}</p>`).join('');

// ---------- screens ----------
const C = () => getComputedStyle(document.documentElement);
function colors() { const c = C(); return {good: c.getPropertyValue('--good').trim(), warn: c.getPropertyValue('--warn').trim(), muted: c.getPropertyValue('--muted').trim(), accent: c.getPropertyValue('--accent').trim()}; }

function uplinkName(u) { return u.id === 'wifi2' ? 'USB Wi-Fi' : {wifi: 'Wi-Fi', phone: u.name || 'Phone', ethernet: 'Ethernet'}[u.kind]; }
function wifiLabel(u) {
	if (!u || !u.ssid) return '';
	if (!u.airline || u.airline.toLowerCase() === u.ssid.toLowerCase()) return u.ssid;
	return `${u.airline} · ${u.ssid}`;
}

function uplinkRow(u) {
	const k = colors();
	const icon = {wifi: I.wifi, phone: I.phone, ethernet: I.eth}[u.kind];
	const on = u.state === 'online';
	const bg = on ? (u.kind === 'phone' ? k.good : k.accent) : (u.kind === 'phone' && u.state === 'standby' ? k.good : '#8e8e93');
	let sub = '', sub2 = '', right = '';
	if (u.kind === 'wifi') {
		const label = wifiLabel(u);
		if (u.needs_driver) sub = 'Needs driver';
		else if (u.state === 'intranet') { sub = label; sub2 = 'No Internet on This Plane'; }
		else if (u.ssid) {
			const detail = u.satellite_gap ? 'Waiting for Signal'
				: {online: !u.airline && u.latency_ms ? ms(u.latency_ms) : '', portal: 'Sign In Required', down: 'Out of range'}[u.state];
			sub = [label, detail].filter(Boolean).join(' · ');
			if (on && u.airline) sub2 = [u.latency_ms ? ms(u.latency_ms) : '', u.remembered ? 'Remembered' : ''].filter(Boolean).join(' · ');
			else if (on && u.remembered) sub2 = 'Signed in · Remembered';
		} else sub = 'Not joined';
	} else if (u.kind === 'phone') {
		sub = !u.plugged ? 'Not plugged in' : u.state === 'standby' ? 'USB · standby' : `USB${u.carrier ? ' · ' + u.carrier : ''}${u.latency_ms ? ' · ' + ms(u.latency_ms) : ''} · ${bytes(u.today)} today`;
	} else sub = 'WAN port';
	if (u.needs_driver) right = `<span class="value">${I.chev}</span>`;
	else if (u.state === 'intranet') right = `<span class="value">${I.chev}</span>`;
	else if (u.state === 'portal') right = `<button class="pill" type="button" data-act="portal_open" data-id="${u.id}">Sign In</button>`;
	else if (u.state === 'login') right = `<span class="value"><span class="dot" style="background:${k.warn}"></span>Signing In</span>`;
	else if (on) right = `<span class="value"><span class="dot" style="background:${k.good}"></span>Online${u.kind === 'wifi' ? I.chev : ''}</span>`;
	else if (u.state === 'standby') right = '<span class="value">Ready</span>';
	else right = `<span class="value">${u.satellite_gap ? 'Waiting' : u.kind === 'phone' && !u.plugged ? '—' : 'Not Connected'}${u.kind === 'wifi' ? I.chev : ''}</span>`;
	const inner = `<div class="left">${ico(icon, bg)}<div><div class="name">${uplinkName(u)}</div><div class="sub${u.airline ? ' wrap' : ''}">${esc(sub)}</div>${sub2 ? `<div class="sub">${esc(sub2)}</div>` : ''}</div></div>${right}`;
	if (u.kind === 'wifi' && u.state === 'portal') {
		const multi = (S.uplinks || []).filter(x => x.state === 'portal').length > 1;
		const fallback = multi ? `Open ${uplinkName(u)} in Browser` : 'Open in Browser';
		return `<div class="row">${inner}</div><button class="row textbtn" type="button" data-act="login" data-id="${u.id}">${esc(fallback)}</button>`;
	}
	return u.kind === 'wifi' ? `<a class="row" href="#${u.id}">${inner}</a>` : `<div class="row">${inner}</div>`;
}

// Satmux Can't Connect: the uplink reaches the internet, no relay does. Every device on the main
// network lands here (web pages go to the router page) until one of these is chosen. VPNs on the
// router come first (S.vpns: none unless set up in uci).
function screenBlocked() {
	const k = colors();
	const vpns = S.vpns || [];
	let h = `<div class="card status" style="margin-top:48px">${I.shield(k.warn, false)}<div class="t">Satmux Can’t Connect</div><div class="d">The plane’s Wi-Fi blocks Satmux.</div></div>`;
	h += vpns.map(v => `<button class="primary" type="button" data-act="use_vpn" data-id="${esc(v.id)}">Use ${esc(v.name)}</button>`).join('');
	h += `<button class="${vpns.length ? 'second' : 'primary'}" type="button" data-act="try_again">Try Again</button><div class="gap"></div>`;
	h += '<div class="group"><button class="row textbtn danger" type="button" data-act="use_direct">Use Without Satmux</button></div><div class="foot">Traffic won’t be protected.</div>';
	return h;
}

function screenHome() {
	if (S.reach === 'blocked') return screenBlocked();
	const k = colors();
	const ups = S.uplinks.filter(u => u.state === 'online');
	const up = ups[0];
	const portals = S.uplinks.filter(u => u.state === 'portal' || u.state === 'login');
	const gaps = S.uplinks.filter(u => u.satellite_gap);
	const intranets = S.uplinks.filter(u => u.state === 'intranet');
	const login = S.login;
	let title, detail, color, ok = true;
	if (S.mode === 'off') { title = 'Off'; detail = 'Not Connected'; color = k.muted; ok = false; }
	else if (S.reach === 'direct' && S.reach_vpn) { title = 'Connected'; detail = S.reach_vpn; color = k.good; }
	else if (S.reach === 'direct') { title = 'Not Protected'; detail = 'Without Satmux'; color = k.warn; ok = false; }
	else if (up) { title = 'Connected'; detail = ups.map(u => u.airline ? wifiLabel(u) : uplinkName(u)).join(' · '); color = k.good; }
	else if (portals.length) { const p = portals[0]; title = 'Sign In Required'; detail = portals.length > 1 ? portals.map(uplinkName).join(' · ') : (p.airline ? wifiLabel(p) : [uplinkName(p), p.ssid].filter(Boolean).join(' · ')); color = k.warn; ok = false; }
	else if (gaps.length) { const gp = gaps[0]; title = 'Waiting for Signal'; detail = wifiLabel(gp) || uplinkName(gp); color = k.warn; ok = false; }
	else if (intranets.length) { const ip = intranets[0]; title = 'No Internet on This Plane'; detail = wifiLabel(ip) || uplinkName(ip); color = k.muted; ok = false; }
	else { title = 'No Internet Connection'; detail = 'Join Wi-Fi or connect a phone'; color = k.warn; ok = false; }
	const devs = S.devices.filter(d => d.online);
	const now = devs.reduce((a, d) => a + d.rx_rate + d.tx_rate, 0);
	let h = '<h1>Satmux Router</h1>';
	if (S.airplane) h += `<div class="banner air" role="status">${I.plane}<span><b>Airplane Mode.</b> Wi-Fi is off.</span></div>`;
	if (login) {
		const u = S.uplinks.find(x => x.id === login.uplink) || {id: login.uplink, kind: 'wifi'};
		const openBtn = window.satmuxDemo ? '' : '<a class="primary" href="http://captive.apple.com/hotspot-detect.html">Sign In</a>';
		const uLbl = wifiLabel(u);
		h += `<div class="banner" role="status"><b>Sign In on ${esc(uplinkName(u))}</b><p>${uLbl ? esc(uLbl) + ' · ' : ''}Ends in ${Math.max(1, Math.ceil(login.seconds / 60))} min.</p><div class="actions">${openBtn}<button class="second" type="button" data-act="login_stop">Done</button></div></div>`;
	}
	h += `<div class="card status">${I.shield(color, ok)}<div class="t">${esc(title)}</div><div class="d">${esc(detail)}</div></div>`;
	const lat = S.latency;
	const g = S.diag;
	if (lat && lat.now_ms != null && S.mode !== 'off' && up) {
		h += `<div class="head">Latency</div><a class="card latency" href="#stats" aria-label="Latency ${ms(lat.now_ms)}, open Details"><div class="lat-top"><b class="tab">${ms(lat.now_ms)}</b><span class="sub">${lat.typical_ms ? `Usually ${lat.typical_ms[0]}–${lat.typical_ms[1]} ms` : ''}</span>${I.chev}</div>${latencyChart(lat.series, 120)}<div class="lat-stats"><div><span class="sub">Quality</span><b style="color:${quality(g) === 'Good' ? 'inherit' : k.warn}">${quality(g)}</b></div><div><span class="sub">Time Saved Today</span><b class="tab">${saved(lat)}</b></div></div></a><div class="gap"></div>`;
	}
	if (S.reach === 'direct') h += '<div class="group"><button class="row textbtn" type="button" data-act="try_again">Try Again</button></div><div class="gap"></div>';
	h += '<div class="head">Internet</div><div class="group">' + S.uplinks.map(uplinkRow).join('') + '</div>';
	h += '<div class="gap"></div>';
	const st = S.speedtest || {}, lastTest = (st.results || [])[0];
	h += '<div class="group">' + linkRow('Speed Test', '#speed', st.running ? 'Testing…' : lastTest ? `${times(lastTest)} faster` : '') + linkRow('Devices', '#devices', `${devs.length} · ${rate(now)}`) + '</div><div class="gap"></div>';
	const n = S.networks;
	h += '<div class="head">Networks</div><div class="group">';
	if (!wifiOn()) {
		h += linkRow('Ethernet', '#devices', plural(devs.filter(d => d.network === 'home').length, 'device'));
		h += linkRow('Wi-Fi', '#prefs', 'Off');
	} else {
		h += linkRow(n.home.ssid, '#prefs', plural(devs.filter(d => d.network === 'home').length, 'device'));
		if (n.shared.available) h += linkRow(n.shared.ssid, '#second', n.shared.enabled ? plural(devs.filter(d => d.network === 'shared').length, 'device') : 'Off');
	}
	h += '</div><div class="gap"></div>';
	h += '<div class="group">' + linkRow('Settings', '#prefs') + linkRow('Details', '#stats') + linkRow('Diagnostics', '#diag') + '</div><div class="gap"></div>';
	h += `<div class="group"><button class="row textbtn" type="button" data-act="power">${S.mode === 'off' ? 'Turn On Satmux' : 'Turn Off Satmux'}</button></div>`;
	return h;
}

// the router's own Wi-Fi networks; off = Ethernet only (the default for a work laptop on a plane).
// Airplane Mode (the side switch) turns them off too.
const wifiOn = () => S.wifi !== false && !S.airplane;

const secs = n => n == null ? '—' : n < 1000 ? Math.round(n) + ' ms' : (n / 1000).toFixed(1) + ' s';
const pct = n => n == null ? '—' : (n < 0.1 && n > 0 ? '<0.1' : n.toFixed(1)) + '%';
// the headline: page loads, total time direct over total time through satmux, pages that loaded both ways;
// older results without page loads: how much faster connections open, averaged over the protocols tested
const CONNECT = [['web', 'Websites'], ['ssh', 'SSH'], ['mail', 'Email']];
const pageNames = t => Object.keys((t.direct && t.direct.pages) || {}).filter(k => t.direct.pages[k] && t.satmux.pages && t.satmux.pages[k]);
const factor = t => {
	const p = pageNames(t);
	if (p.length) return p.reduce((a, k) => a + t.direct.pages[k], 0) / p.reduce((a, k) => a + t.satmux.pages[k], 0);
	const f = CONNECT.map(([k]) => t.direct[k] && t.satmux[k] ? t.direct[k] / t.satmux[k] : 0).filter(x => x > 0);
	if (!f.length) return 1;
	return Math.exp(f.reduce((a, x) => a + Math.log(x), 0) / f.length);
};
const times = t => factor(t).toFixed(1) + '×';
const PHASES = {pages: 'Page Loads', web: 'Websites', ssh: 'SSH', mail: 'Email', quality: 'Latency'};

function screenSpeed() {
	const st = S.speedtest || {results: []};
	const res = st.results || [], last = res[0];
	let h = back('#', 'Satmux Router') + '<h1>Speed Test</h1>';
	if (st.running) {
		h += `<div class="card status"><span class="spin" style="width:44px;height:44px;border-width:4px" aria-hidden="true"></span><div class="t">Testing ${PHASES[st.phase] || ''}…</div><div class="bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(st.progress * 100)}"><span style="width:${Math.round(st.progress * 100)}%"></span></div></div>`;
	} else if (last) {
		const p = pageNames(last), saved = p.length ? p.reduce((a, k) => a + last.direct.pages[k] - last.satmux.pages[k], 0) / p.length : 0;
		h += `<div class="card status"><div class="t" style="font-size:44px;font-weight:700;margin:0">${times(last)}</div><div class="d">${p.length ? 'Faster Page Loads' : 'Faster to Connect'}</div>${saved > 0 ? `<div class="d">${secs(saved)} sooner per page</div>` : ''}</div>`;
	}
	if (last && !st.running) {
		const d = last.direct, m = last.satmux;
		const row = (label, dv, mv, win) => `<div class="cmp-row"><span>${label}</span><span class="tab">${dv}</span><span class="tab${win ? ' win' : ''}">${mv}</span></div>`;
		const head = t => `<div class="cmp-row cmp-head"><span>${t}</span><span>Direct</span><span>Satmux</span></div>`;
		const pd = d.pages || {}, pm = m.pages || {};
		if (Object.keys(pd).length) h += '<div class="card cmp">' + head('Page Loads') + Object.keys(pd).map(k => row(esc(k), secs(pd[k]), secs(pm[k]), pm[k] != null && pd[k] != null && pm[k] < pd[k] * 0.9)).join('') + '</div><div class="gap"></div>';
		h += '<div class="card cmp">' + head('Connect') + CONNECT.map(([k, l]) => row(l, secs(d[k]), secs(m[k]), m[k] != null && d[k] != null && m[k] < d[k] * 0.9)).join('') + '</div><div class="gap"></div>';
		h += '<div class="card cmp">' + head('Quality') + row('Latency', ms(d.latency), ms(m.latency), m.latency < d.latency * 0.9) + row('Jitter', ms(d.jitter), ms(m.jitter), m.jitter < d.jitter * 0.8) + row('Packet Loss', pct(d.loss), pct(m.loss), m.loss != null && d.loss > 0 && m.loss < d.loss * 0.5) + '</div>';
		h += `<div class="foot">${esc(last.network)} · ${esc(since(last.t))}</div>`;
	}
	h += `<button class="primary" type="button" data-act="speedtest" ${st.running ? 'disabled' : ''}>${last ? 'Test Again' : 'Test Speed'}</button><div class="foot" style="text-align:center">Uses about 3 MB.</div>`;
	const prev = res.slice(st.running ? 0 : 1, 8);
	if (prev.length) {
		h += '<div class="head">Previous Tests</div><div class="group">' + prev.map(t => `<div class="row"><div><div class="name">${esc(t.network)}</div><div class="sub">${esc(since(t.t))}</div></div><span class="value"><span class="v tab">${times(t)} faster</span></span></div>`).join('') + '</div>';
	}
	return h;
}

function screenDevices() {
	const sections = [['home', S.networks.home.ssid], ['shared', S.networks.shared.ssid]];
	let h = back('#', 'Satmux Router') + '<h1>Devices</h1>';
	const on = S.devices.filter(d => d.online);
	const today = S.devices.reduce((a, d) => a + d.today_rx + d.today_tx, 0);
	h += `<div class="card big"><div><b>${on.length}</b><span>Connected</span></div><div><b>${rate(on.reduce((a, d) => a + d.rx_rate + d.tx_rate, 0))}</b><span>Now</span></div><div><b>${bytes(today)}</b><span>Today</span></div></div><div class="gap"></div>`;
	for (const [net, label] of sections) {
		if (net === 'shared' && !S.networks.shared.enabled && !S.devices.some(d => d.network === 'shared')) continue;
		const list = S.devices.filter(d => d.network === net).sort((a, b) => (b.online - a.online) || (b.rx_rate + b.tx_rate - a.rx_rate - a.tx_rate) || (b.today_rx - a.today_rx));
		h += `<div class="head">${esc(label)}</div><div class="group">`;
		h += list.length ? list.map(d => `<a class="row" href="#device-${macId(d.mac)}"><div class="left">${devIcon(d.kind)}<div><div class="name">${esc(d.name)}${d.paused ? ' <span class="sub" style="display:inline">· Paused</span>' : ''}</div><div class="sub">${d.online ? esc(d.ip) + ' · ' + bytes(d.today_rx + d.today_tx) + ' today' : 'Last seen ' + esc(since(d.last_seen))}</div></div></div><span class="value"><span class="v tab">${d.paused ? 'Paused' : d.online ? rate(d.rx_rate + d.tx_rate) : 'Offline'}</span>${I.chev}</span></a>`).join('') : '<div class="empty">No devices</div>';
		h += '</div><div class="gap"></div>';
	}
	return h;
}

function screenDevice(mac) {
	const d = S.devices.find(x => x.mac === mac);
	if (!d) return back('#devices', 'Devices') + '<h1>Device</h1><div class="card empty">Device not found</div>';
	const f = draft['dev:' + mac] || (draft['dev:' + mac] = {name: d.name, reserved_ip: d.reserved_ip || d.ip || ''});
	let h = back('#devices', 'Devices');
	h += `<div class="card status" style="margin-top:8px"><span class="dev dev-lg">${I[d.kind] || I.other}</span><div class="t">${esc(d.name)}</div><div class="d">${d.paused ? 'Paused' : d.online ? (!wifiOn() && d.network === 'home' ? 'Connected by Ethernet' : 'Connected to ' + esc(d.network === 'home' ? S.networks.home.ssid : S.networks.shared.ssid)) : 'Last seen ' + since(d.last_seen)}</div></div>`;
	h += `<div class="head">Now</div><div class="card big"><div><b>${d.online ? rate(d.rx_rate) : '—'}</b><span>Download</span></div><div><b>${d.online ? rate(d.tx_rate) : '—'}</b><span>Upload</span></div></div><div class="gap"></div>`;
	h += `<div class="head">Today</div><div class="group">${valueRow('Downloaded', bytes(d.today_rx))}${valueRow('Uploaded', bytes(d.today_tx))}</div><div class="gap"></div>`;
	h += `<div class="group">${field('Name', 'name', f.name)}</div>${errLine(['name'])}<div class="gap"></div>`;
	if (d.network === 'home') {
		h += `<div class="group">${toggleRow('Reserve IP Address', 'reserve', d.reserved)}${d.reserved ? field('IP Address', 'reserved_ip', f.reserved_ip, {inputmode: 'decimal'}) : valueRow('IP Address', d.ip || '—')}</div>`;
		h += errLine(['reserved_ip']) + '<div class="gap"></div>';
	} else h += `<div class="group">${valueRow('IP Address', d.ip || '—')}</div><div class="gap"></div>`;
	h += `<div class="group">${toggleRow('Pause Internet', 'pause', d.paused)}</div><div class="gap"></div>`;
	h += `<div class="group">${valueRow('Network', !wifiOn() && d.network === 'home' ? 'Ethernet' : (d.network === 'home' ? S.networks.home : S.networks.shared).ssid)}${valueRow('MAC Address', d.mac.toUpperCase())}${d.online ? valueRow('Connected', since(d.since)) : ''}</div><div class="gap"></div>`;
	const dirty = f.name !== d.name || (d.reserved && f.reserved_ip !== (d.reserved_ip || d.ip));
	h += `<button class="primary" type="button" data-act="device_save" data-mac="${esc(mac)}" ${dirty ? '' : 'disabled'}>Save</button>`;
	if (!d.online) h += `<div class="gap"></div><div class="group"><button class="row textbtn danger" type="button" data-act="forget" data-mac="${esc(mac)}">Forget This Device</button></div>`;
	return h;
}

function screenKnown() {
	const cur = (S.uplinks.find(u => u.id === 'wifi') || {}).ssid;
	let h = back('#wifi', 'Wi-Fi') + '<h1>Known Networks</h1><div class="group">';
	h += S.known_networks.length ? S.known_networks.map(n => linkRow(n, '#known/' + encodeURIComponent(n), n === cur ? 'Connected' : '')).join('')
		: '<div class="empty">No Known Networks</div>';
	return h + '</div>';
}

function screenKnownNet(ssid) {
	let h = back('#known', 'Known Networks') + `<h1>${esc(ssid)}</h1>`;
	return h + `<div class="group"><button class="row textbtn danger" type="button" data-act="forget_net" data-ssid="${esc(ssid)}">Forget This Network</button></div>`;
}

function screenWifi(id) {
	const w = S.uplinks.find(u => u.id === id) || {};
	let h = back('#', 'Satmux Router') + `<h1>${id === 'wifi2' ? 'USB Wi-Fi' : 'Wi-Fi'}</h1>`;
	if (id === 'wifi2' && w.needs_driver) {
		const linked = S.usb_driver && S.usb_driver.supported;
		h += '<div class="group">' + (linked
			? `<a class="row" href="#usb-driver"><span class="name">Needs the USB Wi-Fi driver.</span><span class="value">${I.chev}</span></a>`
			: '<div class="row"><span class="name">Needs the USB Wi-Fi driver.</span></div>') + '</div>';
		return h;
	}
	if (w.ssid) {
		const wsub = w.state === 'intranet' || w.plane_kind === 'intranet-only' ? 'No Internet on This Plane'
			: w.satellite_gap ? 'Waiting for Signal' : '';
		h += `<div class="group"><a class="row" href="#known/${encodeURIComponent(w.ssid)}"><div class="left"><span style="color:var(--accent)">${I.check}</span><div><div class="name">${esc(wifiLabel(w))}</div>${wsub ? `<div class="sub">${esc(wsub)}</div>` : ''}</div></div><span class="value">${w.secure ? I.lock : ''}<span class="ico" style="width:20px;height:20px;color:var(--ink2)">${I.wifi}</span></span></a></div><div class="gap"></div>`;
	}
	if (draft.join) {
		const j = draft.join;
		h += `<div class="head">Join “${esc(j.ssid)}”</div><div class="group">${field('Password', 'join_pass', j.pass || '', {type: 'password'})}</div>${errLine(['join_pass'])}`;
		h += '<button class="primary" type="button" data-act="join_go">Join</button><button class="second" type="button" data-act="join_cancel">Cancel</button><div class="gap"></div>';
	}
	h += '<div class="head">Networks</div><div class="group">';
	if (!scan) h += '<div class="wait"><span class="spin" aria-hidden="true"></span>Looking for networks…</div>';
	else if (!scan.length) h += '<div class="empty">No networks found</div>';
	else h += scan.filter(n => n.ssid !== w.ssid).map(n => `<button class="row" type="button" data-act="join" data-ssid="${esc(n.ssid)}" data-secure="${n.secure ? 1 : 0}"><div class="left"><div><div class="name">${esc(wifiLabel(n))}</div>${n.plane_kind === 'intranet-only' ? '<div class="sub">No Internet on This Plane</div>' : ''}</div></div><span class="value">${n.secure ? I.lock : ''}<span class="ico" style="width:20px;height:20px;color:var(--ink2);opacity:${0.35 + n.signal * 0.65}">${I.wifi}</span></span></button>`).join('');
	h += '</div><div class="gap"></div>';
	if (id === 'wifi2') return h;
	h += `<div class="group">${toggleRow('Join Known Networks', 'join_known', S.settings.join_known)}${linkRow('Known Networks', '#known', String(S.known_networks.length))}</div><div class="gap"></div>`;
	h += `<div class="head">Phone</div><div class="group">${toggleRow('Phone Backup', 'use_phone', S.settings.use_phone)}</div><div class="foot">Connect iPhone by USB with Personal Hotspot on.</div>`;
	return h;
}

function screenSettings() {
	const n = S.networks;
	const wr = S.settings.wifi_range === 'short' ? 'short' : 'normal';
	const rangeRow = `<div class="row"><span>Wi-Fi Range</span><div class="seg" role="group" aria-label="Wi-Fi Range"><button type="button" data-act="wifi_range" data-range="normal" aria-pressed="${wr === 'normal' ? 'true' : 'false'}">Normal</button><button type="button" data-act="wifi_range" data-range="short" aria-pressed="${wr === 'short' ? 'true' : 'false'}">Short</button></div></div>`;
	let h = back('#', 'Satmux Router') + '<h1>Settings</h1>';
	h += `<div class="head">Wi-Fi</div><div class="group">${toggleRow('Wi-Fi', 'wifi', wifiOn(), S.airplane ? 'disabled' : '')}${wifiOn() ? linkRow('Name', '#edit-home', n.home.ssid) + linkRow('Password', '#edit-home') + rangeRow : ''}</div>${wifiOn() ? '<div class="gap"></div>' : '<div class="foot">Connect devices with Ethernet.</div>'}`;
	if (n.shared.available && wifiOn()) h += `<div class="group">${linkRow('Second Network', '#second', n.shared.enabled ? 'On' : 'Off')}</div><div class="gap"></div>`;
	const signinsCount = (S.saved_signins || []).length;
	h += `<div class="head">Router</div><div class="group">${linkRow('Network', '#lan', S.lan.router_ip)}${linkRow('Router Password', '#password')}${linkRow('Sign-Ins', '#signins', signinsCount ? String(signinsCount) : '')}${toggleRow('Join Plane Wi-Fi Automatically', 'join_plane', S.settings.join_plane !== false)}${toggleRow('Phone Backup', 'use_phone', S.settings.use_phone)}${valueRow('Side Switch', 'Wi-Fi')}</div><div class="gap"></div>`;  // gitleaks:allow
	const drv = S.usb_driver;
	const drvRow = drv && drv.supported ? linkRow('USB Wi-Fi Driver', '#usb-driver', drv.busy ? (drv.installed ? 'Removing…' : 'Installing…') : drv.installed ? 'Installed' : 'Not Installed') : '';
	h += `<div class="head">Software</div><div class="group"><div class="row"><div><div>Satmux ${esc(S.settings.version)}</div><div class="sub">${S.settings.update_checked ? 'Checked ' + since(S.settings.update_checked) : ''}</div></div>${S.settings.update_available ? `<button class="pill" type="button" data-act="update">Update to ${esc(S.settings.update_available)}</button>` : '<span class="value">Up to Date</span>'}</div>${toggleRow('Automatic Updates', 'auto_update', S.settings.auto_update)}${drvRow}</div><div class="gap"></div>`;
	h += '<div class="group"><button class="row textbtn" type="button" data-act="restart">Restart Router</button><button class="row textbtn danger" type="button" data-act="erase">Erase Router</button></div>';
	return h;
}

function screenUsbDriver() {
	const d = S.usb_driver || {};
	let h = back('#prefs', 'Settings') + '<h1>USB Wi-Fi Driver</h1>';
	if (!d.supported) return h + '<div class="card empty">Not Supported</div>';
	const status = d.busy ? (d.installed ? 'Removing…' : 'Installing…') : d.installed ? 'Installed' : 'Not Installed';
	h += `<div class="group">${valueRow('Status', status)}</div><div class="gap"></div>`;
	if (d.busy) {
		h += `<div class="card wait"><span class="spin" aria-hidden="true"></span><span>${status}</span></div>`;
	} else if (d.installed) {
		h += '<div class="group"><button class="row textbtn danger" type="button" data-act="remove_usb_driver">Remove</button></div>';
	} else {
		h += '<button class="primary" type="button" data-act="install_usb_driver">Install</button>';
	}
	return h;
}

// The second network (uci "shared"): on or off, where it exits, its name and password. The name
// follows the exit (<main>-<exit>) until it is given one of its own.
const exitName = id => ((S.exits || []).find(e => e.id === id) || {name: 'Home'}).name;
function screenSecond() {
	const n = S.networks.shared;
	let h = back('#prefs', 'Settings') + '<h1>Second Network</h1>';
	h += `<div class="group">${toggleRow('Second Network', 'shared', n.enabled, wifiOn() ? '' : 'disabled')}</div>`;
	if (!n.enabled) return h;
	h += `<div class="gap"></div><div class="group">${linkRow('Exit', '#second-exit', exitName(n.exit))}${linkRow('Name', '#edit-shared', n.ssid)}${linkRow('Password', '#edit-shared')}</div>`;
	return h + '<div class="foot">Devices rejoin when the name changes.</div>';
}

// Home and your servers, then the VPNs on them that carry everything.
function screenSecondExit() {
	const n = S.networks.shared, exits = S.exits || [];
	const row = e => `<button class="row" type="button" data-act="exit" data-id="${esc(e.id)}"><span class="name">${esc(e.name)}</span>${e.id === n.exit ? `<span style="color:var(--accent)">${I.check}</span>` : ''}</button>`;
	const vpns = exits.filter(e => e.vpn);
	let h = back('#second', 'Second Network') + '<h1>Exit</h1><div class="group">' + exits.filter(e => !e.vpn).map(row).join('') + '</div>';
	if (vpns.length) h += '<div class="gap"></div><div class="head">VPNs</div><div class="group">' + vpns.map(row).join('') + '</div>';
	return h;
}

function iphonePreset(first) {
	let name = String(first || '').trim();
	if (!name) return '';
	const suffix = '’s iPhone', enc = new TextEncoder(), max = 27 - enc.encode(suffix).length;
	while (name && enc.encode(name).length > max) name = name.slice(0, -1).trimEnd();
	return name ? name + suffix : '';
}

function screenEditNet(which) {
	const n = S.networks[which];
	const f = draft['net:' + which] || (draft['net:' + which] = {ssid: n.ssid, pass: '', first_name: ''});
	const presets = (S.name_presets && S.name_presets.length) ? S.name_presets : ['Pixel 9', 'Galaxy S24', 'AndroidAP_4821'];
	const iphone = iphonePreset(f.first_name);
	const presetRow = (p, id = '') => `<button class="row" type="button"${id ? ` id="${id}"` : ''} data-act="net_preset" data-net="${which}" data-ssid="${esc(p)}"><span class="name">${esc(p)}</span>${f.ssid === p ? `<span style="color:var(--accent)">${I.check}</span>` : ''}</button>`;
	let h = which === 'home' ? back('#prefs', 'Settings') : back('#second', 'Second Network');
	h += `<h1>${esc(n.ssid)}</h1>`;
	h += `<div class="group">${field('Name', 'ssid', f.ssid)}${field('Password', 'pass', f.pass, {type: 'password', placeholder: 'Unchanged'})}</div>${errLine(['ssid', 'pass'])}`;
	h += '<div class="foot">Devices will need to rejoin.</div>';
	h += `<div class="head">Suggestions</div><div class="group" id="net-presets">${presets.map(p => presetRow(p)).join('')}${field('First Name', 'first_name', f.first_name || '', {placeholder: 'Optional'})}${iphone ? presetRow(iphone, 'iphone-preset') : ''}</div><div class="gap"></div>`;
	h += `<div class="group">${toggleRow('Hide Network Name', 'net_hidden', !!n.hidden, `data-net="${which}"`)}</div><div class="gap"></div>`;
	h += `<button class="primary" type="button" data-act="net_save" data-net="${which}">Save</button>`;
	return h;
}

function screenLan() {
	const f = draft.lan || (draft.lan = {...S.lan});  // gitleaks:allow
	let h = back('#prefs', 'Settings') + '<h1>Network</h1>';
	h += `<div class="head">Router</div><div class="group">${field('Router Address', 'router_ip', f.router_ip, {inputmode: 'decimal'})}${valueRow('Subnet Mask', '255.255.255.0')}</div>${errLine(['router_ip'])}`;
	h += '<div class="gap"></div>';
	h += `<div class="head">DHCP Range</div><div class="group">${field('Start', 'dhcp_start', f.dhcp_start, {inputmode: 'decimal'})}${field('End', 'dhcp_end', f.dhcp_end, {inputmode: 'decimal'})}</div>${errLine(['dhcp_start', 'dhcp_end'])}<div class="gap"></div>`;
	const res = S.devices.filter(d => d.reserved);
	h += '<div class="head">DHCP Reservations</div><div class="group">';
	h += res.length ? res.map(d => `<a class="row" href="#device-${macId(d.mac)}"><div class="left">${devIcon(d.kind)}<span class="name">${esc(d.name)}</span></div><span class="value"><span class="v tab">${esc(d.reserved_ip)}</span>${I.chev}</span></a>`).join('') : '<div class="empty">No Reservations</div>';
	h += '</div><div class="gap"></div>';
	h += '<button class="primary" type="button" data-act="lan_save">Save</button>';
	return h;
}

function screenPassword() {
	const f = draft.pw || (draft.pw = {pw1: '', pw2: ''});
	let h = back('#prefs', 'Settings') + '<h1>Router Password</h1>';
	h += `<div class="group">${field('New Password', 'pw1', f.pw1, {type: 'password'})}${field('Verify', 'pw2', f.pw2, {type: 'password'})}</div>${errLine(['pw1', 'pw2'])}`;
	h += '<div class="foot">At least 8 characters.</div><button class="primary" type="button" data-act="pw_save">Change Password</button>';
	return h;
}

function screenStats() {
	const s = S.stats;
	let h = back('#', 'Satmux Router') + '<h1>Details</h1>';
	h += `<div class="head">Today</div><div class="card big"><div><b>${bytes(s.today_rx)}</b><span>Downloaded</span></div><div><b>${bytes(s.today_tx)}</b><span>Uploaded</span></div></div><div class="gap"></div>`;
	const lat = S.latency;
	if (lat) {
		h += `<div class="head">Latency</div><div class="card" style="padding:14px 16px 10px"><div style="display:flex;align-items:baseline;justify-content:space-between;gap:12px"><b class="tab" style="font-size:24px;font-weight:600">${ms(lat.now_ms)}</b><span class="sub">${lat.typical_ms ? `Usually ${lat.typical_ms[0]}–${lat.typical_ms[1]} ms` : ''}</span></div>${latencyChart(lat.series)}</div>`;
		h += '<div class="gap"></div>';
		h += `<div class="group">${valueRow('Time Saved Today', saved(lat))}</div><div class="gap"></div>`;
	}
	if (s.by_uplink && s.by_uplink.length) h += '<div class="head">By Connection</div><div class="group">' + s.by_uplink.map(u => valueRow(u.label, bytes(u.bytes))).join('') + '</div><div class="gap"></div>';
	const top = [...S.devices].sort((a, b) => (b.today_rx + b.today_tx) - (a.today_rx + a.today_tx)).slice(0, 5);
	h += '<div class="head">Most Data Today</div><div class="group">' + top.map(d => `<a class="row" href="#device-${macId(d.mac)}"><div class="left">${devIcon(d.kind)}<span class="name">${esc(d.name)}</span></div><span class="value"><span class="v tab">${bytes(d.today_rx + d.today_tx)}</span>${I.chev}</span></a>`).join('') + '</div>';
	return h;
}

function screenSignins() {
	const list = S.saved_signins || [];
	let h = back('#prefs', 'Settings') + '<h1>Sign-Ins</h1><div class="group">';
	h += list.length
		? list.map(s => `<div class="row"><div class="left"><div><div class="name">${esc(s.ssid)}</div><div class="sub">Remembered</div></div></div><button class="textbtn danger" type="button" data-act="forget_signin" data-ssid="${esc(s.ssid)}">Forget</button></div>`).join('')
		: '<div class="empty">No Remembered Sign-Ins</div>';
	return h + '</div>';
}

function screenDiag() {
	const g = S.diag;
	let h = back('#', 'Satmux Router') + '<h1>Diagnostics</h1>';
	h += `<div class="head">Connection</div><div class="group">${valueRow('Server', g.relay || '—')}${valueRow('Quality', quality(g))}${valueRow('Links', `${g.carriers} of ${g.wanted}`)}${valueRow('Fast Opens Today', (S.stats.opens || 0).toLocaleString())}${valueRow('Round Trip', g.rtt_ms ? `Usually ${g.rtt_ms[0]}–${g.rtt_ms[1]} ms` : '—')}</div><div class="gap"></div>`;
	h += `<div class="head">Router</div><div class="group">${valueRow('Model', g.model)}${valueRow('Serial Number', g.serial)}${valueRow('Firmware', g.firmware)}${valueRow('Uptime', g.uptime)}${valueRow('Memory Free', g.mem_free)}</div><div class="gap"></div>`;
	if (!window.satmuxDemo) h += '<div class="group"><a class="row textbtn" href="/cgi-bin/satmux-api/diagnostics.txt" download>Download Diagnostics</a><a class="row textbtn" href="/cgi-bin/satmux-api/signin-trace.json" download>Download Sign-In Trace</a></div>';
	return h;
}

// ---------- first setup ----------
function screenSetup() {
	const step = S.setup.step;
	if (step === 1) {
		const f = draft.setup || (draft.setup = {home_ssid: S.setup.default_home, home_pass: S.setup.default_home_pass || '', router_pass: ''});
		let h = '<div class="step">Step 1 of 3</div><h1>Wi-Fi</h1>';
		h += `<div class="head">Network</div><div class="group">${field('Name', 'home_ssid', f.home_ssid)}${field('Password', 'home_pass', f.home_pass, {placeholder: 'At least 8 characters'})}</div>${errLine(['home_ssid', 'home_pass'])}${S.setup.default_home_pass ? '<div class="foot">Password from the router’s label.</div>' : '<div class="gap"></div>'}`;
		h += `<div class="head">Router Password</div><div class="group">${field('Password', 'router_pass', f.router_pass, {type: 'password', placeholder: 'At least 8 characters'})}</div>${errLine(['router_pass'])}<div class="gap"></div>`;
		h += '<button class="primary" type="button" data-act="setup1">Continue</button>';
		return h;
	}
	if (step === 2) {
		let h = '<div class="step">Step 2 of 3</div><h1>Connect to Home</h1><div class="head">On This Device</div>';
		h += '<div class="group">' + ['Open your satmux page', 'Choose Add Device', 'Choose Router, then Set Up Router'].map((t, i) => `<div class="row"><div class="left"><span class="num">${i + 1}</span><span>${t}</span></div></div>`).join('') + '</div>';
		h += '<div class="gap"></div>';
		if (draft.paste != null) {
			h += `<div class="head">Device Link</div><div class="group"><textarea data-field="paste" placeholder="satmux://…" aria-label="Device link">${esc(draft.paste)}</textarea></div>${errLine(['paste'])}`;
			h += '<button class="primary" type="button" data-act="paste_go">Continue</button><button class="second" type="button" data-act="paste_cancel">Cancel</button>';
		} else {
			h += '<div class="card wait"><span class="spin" aria-hidden="true"></span><span>Waiting…</span></div><div class="gap"></div>';
			h += '<button class="second" type="button" data-act="paste">Paste Link Instead</button>';
		}
		return h;
	}
	const k = colors();
	let h = `<div class="step">Step 3 of 3</div><h1>Setup Complete</h1><div class="card status">${I.shield(k.good, true)}<div class="t">Connected</div><div class="d">Automatic</div></div>`;
	h += '<div class="group">' + valueRow('Side Switch', 'Wi-Fi') + '</div><div class="gap"></div>';
	h += '<div class="group">' + linkRow('Join Wi-Fi', '#wifi') + '</div><div class="gap"></div>';
	h += '<button class="primary" type="button" data-act="setup_done">Done</button>';
	return h;
}

function screenSignin() {
	return `<h1 style="margin-top:48px">Satmux Router</h1><div class="group">${field('Password', 'signin', draft.signin || '', {type: 'password'})}</div>${errLine(['signin'])}<button class="primary" type="button" data-act="signin">Sign In</button>`;
}

// ---------- render ----------
function route() { return (location.hash || '#').slice(1); }
function render() {
	if (!S) return;
	const r = route();
	let html;
	if (S.signin && S.blocked) html = screenBlocked();
	else if (S.signin) html = screenSignin();
	else if (S.setup && S.setup.step < 4 && !r.startsWith('wifi')) html = screenSetup();
	else if (r === '' || r === '/') html = screenHome();
	else if (r === 'devices') html = screenDevices();
	else if (r === 'speed') html = screenSpeed();
	else if (r.startsWith('device-')) html = screenDevice(macFrom(r.slice(7)));
	else if (r === 'wifi' || r === 'wifi2') { const w = S.uplinks.find(u => u.id === r) || {}; if (scanFor !== r) { scan = null; scanFor = r; } html = screenWifi(r); if (!scan && !w.needs_driver) loadScan(); }
	else if (r === 'known') html = screenKnown();
	else if (r.startsWith('known/')) html = screenKnownNet(decodeURIComponent(r.slice(6)));
	else if (r === 'prefs') html = screenSettings();
	else if (r === 'signins') html = screenSignins();
	else if (r === 'usb-driver') html = screenUsbDriver();
	else if (r === 'second') html = screenSecond();
	else if (r === 'second-exit') html = screenSecondExit();
	else if (r.startsWith('edit-')) html = screenEditNet(r.slice(5) === 'shared' ? 'shared' : 'home');
	else if (r === 'lan') html = screenLan();
	else if (r === 'password') html = screenPassword();
	else if (r === 'stats') html = screenStats();
	else if (r === 'diag') html = screenDiag();
	else html = screenHome();
	const focus = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.field : null;
	const app = $('#app');
	app.innerHTML = html;
	if (focus) { const el = app.querySelector(`[data-field="${focus}"]`); if (el) { el.focus(); if (el.setSelectionRange && el.type !== 'number') { const n = el.value.length; try { el.setSelectionRange(n, n); } catch (e) { /* not a text input */ } } } }
	if (window.satmuxDemo && window.satmuxDemo.renderBar) window.satmuxDemo.renderBar();
}

function maybeAutoLand() {
	if (landed || !S || S.signin || (S.setup && S.setup.step < 4)) return;
	landed = true;
	if (route() !== '' && route() !== '/') return;
	if (S.mode === 'off' || S.reach === 'blocked' || S.reach === 'direct' || S.login) return;
	const active = (S.uplinks || []).some(u => u.state === 'online' || u.state === 'portal' || u.state === 'login' || u.state === 'standby' || u.state === 'intranet' || u.satellite_gap);
	if (!active) location.hash = '#wifi';
}

async function refresh() {
	try { S = await API.get('state'); } catch (e) { $('#app').innerHTML = `<h1>Satmux Router</h1><div class="card empty">Can’t connect to the router.</div>`; return; }
	maybeAutoLand();
	const editing = document.activeElement && document.activeElement.dataset && document.activeElement.dataset.field;
	if (!editing) render();
}
window.satmuxRefresh = () => refresh();
let speedTimer = null;
function speedPoll() {
	clearInterval(speedTimer);
	speedTimer = setInterval(async () => { await refresh(); if (!S.speedtest || !S.speedtest.running) { clearInterval(speedTimer); if (route() === 'speed') render(); } }, 500);
}
async function loadScan() { const r = route(); scan = null; try { scan = (await API.get(r === 'wifi2' ? 'scan?uplink=wifi2' : 'scan')).networks; } catch (e) { scan = []; } if (route() === r) render(); }

async function act(name, body, okMsg) {
	if (busy) return false;
	busy = true;
	try { const r = await API.post(name, body); if (okMsg) toast(okMsg); await refresh(); return r || true; }
	catch (e) { toast(e.message); return false; }
	finally { busy = false; }
}

// ---------- validation ----------
function checkPass(key, v, required = true) {
	if (!v && !required) return;
	if (!v || v.length < 8) errors[key] = 'At least 8 characters.';
	else if (v.length > 63) errors[key] = 'At most 63 characters.';
}
function checkSsid(key, v) {
	if (!v.trim()) errors[key] = 'Enter a name.';
	else if (new TextEncoder().encode(v).length > 32) errors[key] = 'Name too long.';
}

// ---------- events ----------
document.addEventListener('input', e => {
	const k = e.target.dataset.field;
	if (!k) return;
	const r = route();
	const v = e.target.value;
	if (S && S.setup && S.setup.step === 1) draft.setup[k] = v;
	else if (S && S.setup && S.setup.step === 2 && k === 'paste') draft.paste = v;
	else if (r.startsWith('device-')) { draft['dev:' + macFrom(r.slice(7))][k] = v; const b = $('[data-act="device_save"]'); if (b) b.disabled = false; }
	else if (r.startsWith('edit-')) {
		const w = r.slice(5) === 'shared' ? 'shared' : 'home';
		const f = draft['net:' + w];
		f[k] = v;
		if (k === 'first_name') {
			const box = $('#net-presets');
			if (box) {
				const p = iphonePreset(v);
				let row = $('#iphone-preset');
				if (p) {
					if (!row) {
						row = document.createElement('button');
						row.className = 'row';
						row.type = 'button';
						row.id = 'iphone-preset';
						row.dataset.act = 'net_preset';
						row.dataset.net = w;
						box.appendChild(row);
					}
					row.dataset.ssid = p;
					row.innerHTML = `<span class="name">${esc(p)}</span>${f.ssid === p ? `<span style="color:var(--accent)">${I.check}</span>` : ''}`;
				} else if (row) row.remove();
			}
		} else if (k === 'ssid') {
			document.querySelectorAll('[data-act="net_preset"]').forEach(btn => {
				const p = btn.dataset.ssid;
				btn.innerHTML = `<span class="name">${esc(p)}</span>${v === p ? `<span style="color:var(--accent)">${I.check}</span>` : ''}`;
			});
		}
	}
	else if (r === 'lan') draft.lan[k] = v;  // gitleaks:allow
	else if (r === 'password') draft.pw[k] = v;
	else if ((r === 'wifi' || r === 'wifi2') && draft.join) draft.join.pass = v;
	else if (k === 'signin') draft.signin = v;
	delete errors[k];
});
document.addEventListener('keydown', e => {
	if (e.key !== 'Enter' || !e.target.dataset || !e.target.dataset.field || e.target.tagName === 'TEXTAREA') return;
	const b = document.querySelector('.primary:not(:disabled)');
	if (b) { e.preventDefault(); b.click(); }
});
window.addEventListener('hashchange', () => { errors = {}; window.scrollTo(0, 0); render(); });

document.addEventListener('click', async e => {
	const el = e.target.closest('[data-act]');
	if (!el || el.disabled) return;
	const a = el.dataset.act;
	const r = route();
	errors = {};
	switch (a) {
	case 'try_again': await act('try_again', {}, 'Trying again…'); break;
	case 'use_direct': await act('use_direct', {}, 'Not protected'); break;
	case 'use_vpn': await act('use_vpn', {id: el.dataset.id}); break;
	case 'exit': if (el.dataset.id !== S.networks.shared.exit && await act('shared_exit', {exit: el.dataset.id})) location.hash = '#second'; break;
	case 'power': await act('mode', {mode: S.mode === 'off' ? 'satmux' : 'off'}); break;
	case 'portal_open': {
		const up = el.dataset.id;
		const res = await act('portal_start', {uplink: up});
		if (!res) break;
		if (res.online) { toast('Signed in'); break; }
		if (res.error) { toast(res.error); break; }
		if (res.demo_portal && window.satmuxDemo && window.satmuxDemo.openPortal) {
			window.satmuxDemo.openPortal(up);
			break;
		}
		if (res.url) location.href = res.url;
		break;
	}
	case 'forget_signin': if (await ask(`Forget sign-in for “${el.dataset.ssid}”?`, 'Forget', true)) await act('forget_signin', {ssid: el.dataset.ssid}, 'Forgotten'); break;
	case 'login': if (await act('login', {uplink: el.dataset.id}) && !window.satmuxDemo) location.href = 'http://captive.apple.com/hotspot-detect.html'; break;
	case 'login_stop': await act('login_stop'); break;
	case 'speedtest': await act('speedtest'); speedPoll(); break;
	case 'use_phone': case 'join_known': case 'join_plane': case 'auto_update':
		await act('settings', {[a]: !S.settings[a]}); break;
	case 'wifi_range': {
		const cur = S.settings.wifi_range === 'short' ? 'short' : 'normal';
		if (el.dataset.range !== cur) await act('settings', {wifi_range: el.dataset.range});
		break;
	}
	case 'net_hidden': {
		const w = el.dataset.net, n = S.networks[w];
		await act('network', {net: w, hidden: !n.hidden});
		break;
	}
	case 'net_preset': {
		const w = el.dataset.net;
		const f = draft['net:' + w] || (draft['net:' + w] = {ssid: S.networks[w].ssid, pass: '', first_name: ''});
		f.ssid = el.dataset.ssid;
		delete errors.ssid;
		render();
		break;
	}
	case 'wifi':
		if (wifiOn()) await act('wifi', {enabled: false}, 'Wi-Fi off');
		else if (await ask('Turn on Wi-Fi? Some airlines don’t allow personal hotspots.', 'Turn On')) await act('wifi', {enabled: true}, 'Wi-Fi on');
		break;
	case 'shared': {
		const n = S.networks.shared, r = await act('shared', {enabled: !n.enabled}, `${n.ssid} ${n.enabled ? 'off' : 'on'}`);
		if (r && r.password) await notice(`${n.ssid} Password`, r.password);
		break;
	}
	case 'reserve': case 'pause': {
		const mac = macFrom(r.slice(7)), d = S.devices.find(x => x.mac === mac);
		if (a === 'reserve') {
			if (d.reserved) await act('device', {mac, reserved: false});
			else { const ipv = (draft['dev:' + mac] || {}).reserved_ip || d.ip; draft['dev:' + mac] = {...draft['dev:' + mac], reserved_ip: ipv}; await act('device', {mac, reserved: true, reserved_ip: ipv}); }
		} else await act('device', {mac, paused: !d.paused});
		break;
	}
	case 'device_save': {
		const mac = el.dataset.mac, d = S.devices.find(x => x.mac === mac), f = draft['dev:' + mac];
		const body = {mac, name: f.name.trim()};
		if (!body.name) errors.name = 'Enter a name.';
		if (d.reserved) {
			const v = ip4(f.reserved_ip), base = ip4(S.lan.router_ip);  // gitleaks:allow
			if (v == null) errors.reserved_ip = 'Invalid IP address.';
			else if ((v & 0xffffff00) !== (base & 0xffffff00) || (v & 255) === 0 || (v & 255) === 255) errors.reserved_ip = `Must be between ${S.lan.router_ip.replace(/\.\d+$/, '.1')} and ${S.lan.router_ip.replace(/\.\d+$/, '.254')}.`;  // gitleaks:allow
			else if (v === base) errors.reserved_ip = 'Address used by the router.';
			else if (S.devices.some(x => x.mac !== mac && x.reserved && x.reserved_ip === f.reserved_ip.trim())) errors.reserved_ip = 'Address already reserved.';
			body.reserved_ip = f.reserved_ip.trim();
		}
		if (Object.keys(errors).length) { render(); break; }
		if (await act('device', body, 'Saved')) delete draft['dev:' + mac];
		break;
	}
	case 'forget_net': if (await ask(`Forget “${el.dataset.ssid}”?`, 'Forget', true)) { if (await act('forget_network', {ssid: el.dataset.ssid})) location.hash = '#known'; } break;
	case 'forget': if (await ask('Forget this device?', 'Forget Device', true)) { if (await act('forget', {mac: el.dataset.mac})) location.hash = '#devices'; } break;
	case 'net_save': {
		const w = el.dataset.net, f = draft['net:' + w];
		checkSsid('ssid', f.ssid);
		if (w === 'home' && !errors.ssid && new TextEncoder().encode(f.ssid.trim()).length > 27) errors.ssid = 'Name too long.';
		checkPass('pass', f.pass, false);
		if (Object.keys(errors).length) { render(); break; }
		if (await act('network', {net: w, ssid: f.ssid.trim(), pass: f.pass || undefined}, 'Saved')) { delete draft['net:' + w]; location.hash = w === 'home' ? '#prefs' : '#second'; }
		break;
	}
	case 'lan_save': {
		const f = draft.lan, rip = ip4(f.router_ip), s = ip4(f.dhcp_start), en = ip4(f.dhcp_end);  // gitleaks:allow
		const priv = v => (v >>> 24) === 10 || (v >>> 20) === (172 << 4 | 1) || (v >>> 16) === (192 << 8 | 168);
		if (rip == null || !priv(rip) || (rip & 255) === 0 || (rip & 255) === 255) errors.router_ip = 'Use a private address.';
		if (!errors.router_ip) {
			const net = rip & 0xffffff00;
			if (s == null || (s & 0xffffff00) !== net || (s & 255) === 0) errors.dhcp_start = `Must be in ${f.router_ip.replace(/\.\d+$/, '.x')}.`;
			if (en == null || (en & 0xffffff00) !== net || (en & 255) === 255) errors.dhcp_end = `Must be in ${f.router_ip.replace(/\.\d+$/, '.x')}.`;
			if (!errors.dhcp_start && !errors.dhcp_end && s > en) errors.dhcp_end = 'End must be after start.';
			if (!errors.dhcp_start && !errors.dhcp_end && rip >= s && rip <= en) errors.router_ip = 'Must be outside the DHCP range.';
		}
		if (Object.keys(errors).length) { render(); break; }
		render();
		const changedIp = f.router_ip.trim() !== S.lan.router_ip;  // gitleaks:allow
		if (changedIp && !(await ask(`Change router address to ${f.router_ip.trim()}? Devices will reconnect.`, 'Change Address'))) break;
		if (await act('lan', {router_ip: f.router_ip.trim(), dhcp_start: f.dhcp_start.trim(), dhcp_end: f.dhcp_end.trim()}, 'Saved')) {
			delete draft.lan;  // gitleaks:allow
			if (changedIp && !window.satmuxDemo) setTimeout(() => { location.href = `http://${f.router_ip.trim()}/satmux/`; }, 4000);
		}
		break;
	}
	case 'pw_save': {
		const f = draft.pw;
		checkPass('pw1', f.pw1);
		if (!errors.pw1 && f.pw1 !== f.pw2) errors.pw2 = 'Passwords don’t match.';
		if (Object.keys(errors).length) { render(); break; }
		if (await act('password', {password: f.pw1}, 'Password changed')) { delete draft.pw; location.hash = '#prefs'; }
		break;
	}
	case 'restart': if (await ask('Restart router? Devices will be offline for about a minute.', 'Restart')) await act('restart', {}, 'Restarting…'); break;
	case 'erase': if (await ask('Erase router? All settings will be removed.', 'Erase Router', true)) { draft = {}; await act('erase', {}, 'Erased'); location.hash = '#'; } break;
	case 'update': await act('update', {}, 'Updating…'); break;
	case 'install_usb_driver': if (await ask('Install USB Wi-Fi driver? The router restarts. Unplug the adapter first.', 'Install')) await act('install_usb_driver', {}, 'Installing…'); break;
	case 'remove_usb_driver': if (await ask('Remove USB Wi-Fi driver? The router restarts.', 'Remove', true)) await act('remove_usb_driver', {}, 'Removing…'); break;
	case 'join': draft.join = {ssid: el.dataset.ssid, secure: el.dataset.secure === '1', pass: ''}; if (!draft.join.secure) { const j = draft.join; draft.join = null; await act('join', {ssid: j.ssid, uplink: route()}, `Joining ${j.ssid}…`); location.hash = '#'; } else { render(); const i = $('[data-field="join_pass"]'); if (i) i.focus(); } break;
	case 'join_go': { const j = draft.join; checkPass('join_pass', j.pass); if (errors.join_pass) { render(); break; } if (await act('join', {ssid: j.ssid, pass: j.pass, uplink: route()}, `Joining ${j.ssid}…`)) { draft.join = null; location.hash = '#'; } break; }
	case 'join_cancel': draft.join = null; render(); break;
	case 'setup1': {
		const f = draft.setup;
		checkSsid('home_ssid', f.home_ssid); checkPass('home_pass', f.home_pass);
		if (!errors.home_ssid && new TextEncoder().encode(f.home_ssid.trim()).length > 27) errors.home_ssid = 'Name too long.';
		checkPass('router_pass', f.router_pass);
		if (Object.keys(errors).length) { render(); break; }
		await act('setup_wifi', {home_ssid: f.home_ssid.trim(), home_pass: f.home_pass, router_pass: f.router_pass});
		break;
	}
	case 'paste': draft.paste = ''; render(); { const t = $('textarea'); if (t) t.focus(); } break;
	case 'paste_cancel': draft.paste = null; render(); break;
	case 'paste_go': {
		const v = (draft.paste || '').trim();
		if (!/^satmux:\/\/\S+$/.test(v)) { errors.paste = 'Not a satmux link.'; render(); break; }
		if (await act('profile', {link: v}, 'Connected')) draft.paste = null;
		break;
	}
	case 'setup_done': await act('setup_done'); location.hash = '#'; break;
	case 'signin': if (await act('signin', {password: draft.signin || ''})) draft.signin = ''; else { errors.signin = 'Wrong password.'; render(); } break;
	}
});

// The satmux page's Set Up Router opens this page as /satmux/#key=<satmux link>. The key is read here,
// never sent in a URL to the server, and removed from the address bar and history at once.
async function takeKey() {
	const m = /^#key=(.+)$/.exec(location.hash);
	if (!m) return;
	history.replaceState(null, '', location.pathname + location.search);
	let link;
	try { link = decodeURIComponent(m[1]); } catch (e) { return; }
	if (!/^satmux:\/\/\S+$/.test(link)) return;
	await refresh();
	if (S && S.setup && S.setup.step === 1) { draft.pendingKey = link; toast('Finish Wi-Fi setup first.'); return; }
	await act('profile', {link}, 'Connected');
}

(async () => {
	await takeKey();
	await refresh();
	setInterval(async () => {
		if (document.hidden) return;
		if (draft.pendingKey && S && S.setup && S.setup.step === 2) { const k = draft.pendingKey; draft.pendingKey = null; await act('profile', {link: k}, 'Connected'); return; }
		refresh();
	}, 3000);
})();
