// Demo API for the router web app: made-up state that changes as you use the page. Loaded only in
// previews and tests; the router package does not install this file.
'use strict';
(() => {
	const now = () => Math.floor(Date.now() / 1000);
	const MB = 1e6, GB = 1e9;
	const scenarios = {setup: 'First Setup', plane: 'On a Plane', wired: 'Work Laptop', login: 'Logging In', blocked: 'Blocked', airplane: 'Airplane Mode', phone: 'On Phone'};
	let scenario = 'plane';
	let S;

	function devices() {
		const t = now();
		return [
			{mac: 'a4:83:e7:12:4f:01', name: 'iPhone', kind: 'phone', network: 'home', ip: '192.0.2.23', online: true, rx: 2.4e6, tx: 3.1e5, today_rx: 1.21 * GB, today_tx: 84 * MB, since: t - 5400, reserved: true, reserved_ip: '192.0.2.23', paused: false},
			{mac: 'f0:18:98:3a:c2:11', name: 'MacBook Pro', kind: 'laptop', network: 'home', ip: '192.0.2.31', online: true, rx: 6.8e6, tx: 9.2e5, today_rx: 2.9 * GB, today_tx: 310 * MB, since: t - 7200, reserved: true, reserved_ip: '192.0.2.31', paused: false},
			{mac: '3c:22:fb:9e:01:7a', name: 'iPad', kind: 'tablet', network: 'home', ip: '192.0.2.44', online: true, rx: 1.1e6, tx: 6e4, today_rx: 640 * MB, today_tx: 22 * MB, since: t - 3000, reserved: false, paused: false},
			{mac: '7c:04:d0:55:aa:02', name: 'Apple Watch', kind: 'watch', network: 'home', ip: '192.0.2.47', online: true, rx: 2e4, tx: 8e3, today_rx: 18 * MB, today_tx: 4 * MB, since: t - 5300, reserved: false, paused: false},
			{mac: '18:65:90:c3:7d:44', name: 'Work Laptop', kind: 'laptop', network: 'home', ip: '192.0.2.52', online: true, rx: 3.3e6, tx: 4.4e5, today_rx: 1.6 * GB, today_tx: 120 * MB, since: t - 6100, reserved: false, paused: false},
			{mac: 'dc:a6:32:08:91:5e', name: 'Pixel 8', kind: 'phone', network: 'shared', ip: '198.51.100.19', online: true, rx: 4e5, tx: 5e4, today_rx: 210 * MB, today_tx: 15 * MB, since: t - 1800, reserved: false, paused: false},
			{mac: '00:1a:2b:77:10:c9', name: 'Fire TV Stick', kind: 'tv', network: 'home', ip: '', online: false, rx: 0, tx: 0, today_rx: 0, today_tx: 0, last_seen: t - 86400 * 3, reserved: false, paused: false},
		];
	}

	// a satellite round trip: ~600 ms with slow drift and the odd spike
	function latencySeries(mid) {
		const out = [];
		let v = mid;
		for (let i = 0; i < 60; i++) { v += (mid - v) * 0.2 + (Math.random() - 0.5) * 30; out.push(Math.round(v + (Math.random() < 0.06 ? 120 + Math.random() * 160 : 0))); }
		return out;
	}

	// speed test results: connect times near what the lab measured on a satellite link (~600 ms round trip)
	// and a fast ground link; page loads estimated from the round trips each side needs (not measured yet)
	const jit = n => Math.round(n * (0.9 + Math.random() * 0.2) * 10) / 10;
	const pages = (w, b, g, a) => ({Wikipedia: jit(w), 'BBC News': jit(b), GitHub: jit(g), Apple: jit(a)});
	const plane = () => ({
		direct: {pages: pages(4900, 6400, 5600, 5800), web: jit(2480), ssh: jit(1900), mail: jit(2600), loss: jit(1.8), jitter: jit(84), latency: jit(642)},
		satmux: {pages: pages(1900, 2700, 2200, 2400), web: jit(860), ssh: jit(700), mail: jit(910), loss: 0, jitter: jit(80), latency: jit(655)},
	});
	const ground = () => ({
		direct: {pages: pages(600, 950, 550, 800), web: jit(420), ssh: jit(310), mail: jit(450), loss: jit(0.4), jitter: jit(9), latency: jit(48)},
		satmux: {pages: pages(520, 820, 480, 700), web: jit(250), ssh: jit(190), mail: jit(260), loss: 0, jitter: jit(8), latency: jit(52)},
	});

	function base() {
		return {
			setup: {step: 4, default_home: 'satmux-7Q3D', default_home_pass: 'h4Kp9xRt2w'},
			mode: 'satmux', exit: 'Singapore', login: null, has_profile: true, wifi: true, airplane: false, reach: 'ok', reach_vpn: null, vpns: [],
			uplinks: [
				{id: 'wifi', kind: 'wifi', ssid: 'Cabin-WiFi', secure: false, state: 'online', connections: 6, latency_ms: 640},
				{id: 'phone', kind: 'phone', name: 'iPhone', plugged: true, state: 'standby', carrier: '5G', today: 0},
				{id: 'ethernet', kind: 'ethernet', state: 'down'},
			],
			networks: {home: {ssid: 'satmux-7Q3D', enabled: true}, shared: {ssid: 'satmux-7Q3D-home', enabled: true, available: true, exit: 'home', custom_name: false}},
			exits: [{id: 'home', name: 'Home'}, {id: 'parents-house.vpn.example.com', name: 'Parents’ House'}, {id: 'office.vpn.example.com', name: 'Office'},
				{id: 'vpn:7c2e9a41', name: 'Work', vpn: true}],
			speedtest: {running: false, phase: '', progress: 0, results: [
				{t: now() - 3600 * 2, network: 'Cabin-WiFi', ...plane()},
				{t: now() - 86400 * 2, network: 'Hotel-Guest', ...ground()},
			]},
			latency: {now_ms: 640, typical_ms: [610, 690], series: latencySeries(640)},
			devices: devices(),
			lan: {router_ip: '192.0.2.1', dhcp_start: '192.0.2.100', dhcp_end: '192.0.2.249'},
			settings: {use_phone: true, join_known: true, auto_update: true, vpn: true, version: '0.8.0', update_checked: now() - 3600 * 5, update_available: null},
			known_networks: ['Cabin-WiFi', 'Airport-Free-WiFi', 'Hotel-Guest', 'Lounge-Guest', 'Home'],
			diag: {relay: 'Singapore (home)', carriers: 12, wanted: 12, streams: 214, rtt_ms: [610, 680], model: 'GL.iNet GL-MG1300', serial: 'MG13A2K07Q3D', firmware: '4.7.0 (OpenWrt 23.05)', uptime: '2 hours, 14 minutes', mem_free: '61 MB'},
		};
	}

	function load(name) {
		scenario = name;
		S = base();
		const w = S.uplinks[0], p = S.uplinks[1];
		if (name === 'setup') { S.setup.step = 1; S.has_profile = false; S.networks.shared = {ssid: 'satmux-7Q3D-home', enabled: false, available: false, exit: 'home', custom_name: false}; S.devices = S.devices.slice(0, 1); w.ssid = ''; w.state = 'down'; S.uplinks[2].state = 'online'; }
		if (name === 'wired') {
			const t = now();
			S.wifi = false;
			S.devices = [{mac: '18:65:90:c3:7d:44', name: 'Work Laptop', kind: 'laptop', network: 'home', ip: '192.0.2.20', online: true, rx: 3.3e6, tx: 4.4e5, today_rx: 1.6 * GB, today_tx: 120 * MB, since: t - 6100, reserved: false, paused: false}];
		}
		if (name === 'login') { S.latency.now_ms = null; w.state = 'login'; w.connections = 0; S.login = {uplink: 'wifi', seconds: 240}; p.plugged = false; p.state = 'down'; }
		if (name === 'blocked') { S.reach = 'blocked'; S.latency.now_ms = null; S.diag.carriers = 0; w.ssid = 'Plane-WiFi'; }
		if (name === 'airplane') { S.airplane = true; S.devices = S.devices.filter(d => d.kind === 'laptop' && d.network === 'home').slice(0, 1); }
		if (name === 'phone') { w.state = 'down'; p.state = 'online'; p.today = 1.2 * GB; p.latency_ms = 58; S.latency = {now_ms: 58, typical_ms: [45, 80], series: latencySeries(60)}; S.devices.forEach(d => { if (d.online) { d.rx *= 0.6; d.tx *= 0.6; } }); }
	}

	function snapshot() {
		const j = n => n * (0.75 + Math.random() * 0.5);
		const st = JSON.parse(JSON.stringify(S));
		st.devices.forEach(d => { d.rx_rate = d.online && !d.paused ? Math.round(j(d.rx)) : 0; d.tx_rate = d.online && !d.paused ? Math.round(j(d.tx)) : 0; });
		const tot = S.devices.reduce((a, d) => [a[0] + d.today_rx, a[1] + d.today_tx], [0, 0]);
		if (S.latency && S.latency.now_ms != null && Math.random() < 0.35) {
			const base = scenario === 'phone' ? 60 : 640, n = Math.round(base + (Math.random() - 0.5) * base * 0.08);
			S.latency.series = S.latency.series.slice(1).concat(n); S.latency.now_ms = n;
			const wl = S.uplinks.find(u => u.state === 'online'); if (wl) wl.latency_ms = n;
		}
		st.latency = JSON.parse(JSON.stringify(S.latency));
		if (Math.random() < 0.2 && S.reach === 'ok') S.diag.carriers = Math.random() < 0.8 ? 12 : 11;
		st.diag = {...S.diag};
		st.stats = {rtt_saved: scenario === 'phone' ? 860 : 1240, opens: scenario === 'phone' ? 610 : 930, today_rx: tot[0], today_tx: tot[1], by_uplink: [{label: 'Wi-Fi', bytes: (tot[0] + tot[1]) * (scenario === 'phone' ? 0.55 : 0.97)}, {label: 'iPhone', bytes: (tot[0] + tot[1]) * (scenario === 'phone' ? 0.45 : 0.03)}, {label: 'Ethernet', bytes: 0}]};
		if (S.login) S.login.seconds = Math.max(30, S.login.seconds - 3);
		// the satmux page's Set Up Router, simulated a few seconds after step 2 opens
		if (S.setup.step === 2 && !S._handoff) { S._handoff = setTimeout(() => { S.setup.step = 3; S.has_profile = true; S.networks.shared.available = true; }, 6000); }
		return st;
	}

	const fail = msg => { throw new Error(msg); };
	// the second network's name while it follows its exit: <main>-<exit>, within 32 bytes
	const slug = label => label.replace(/[’'`]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'server';
	const follow = id => {
		const base = S.networks.home.ssid, e = S.exits.find(x => x.id === id) || {name: 'Home'};
		return `${base}-${(id === 'home' ? 'home' : slug(e.name)).slice(0, Math.max(0, 31 - base.length)).replace(/-+$/, '')}`;
	};
	const wait = ms => new Promise(r => setTimeout(r, ms));

	window.satmuxDemo = {
		async get(path) {
			await wait(120);
			if (path === 'state') return snapshot();
			if (path === 'scan') { await wait(900); return {networks: [{ssid: 'Cabin-WiFi', secure: false, signal: 0.9}, {ssid: 'Cabin-Premium', secure: true, signal: 0.8}, {ssid: 'Airport-Free-WiFi', secure: false, signal: 0.5}, {ssid: 'Lounge-Guest', secure: true, signal: 0.35}]}; }
			fail('Not found');
		},
		async post(action, b) {
			await wait(250);
			const dev = () => S.devices.find(d => d.mac === b.mac) || fail('No such device');
			switch (action) {
			case 'mode': S.mode = b.mode; break;
			case 'login': { const u = S.uplinks.find(x => x.id === b.uplink); u.state = 'login'; S.login = {uplink: u.id, seconds: 300}; break; }
			case 'speedtest': {
				if (S.speedtest.running) break;
				const t0 = Date.now(), net = (S.uplinks.find(u => u.state === 'online') || {}).ssid || 'iPhone';
				const order = ['pages', 'web', 'ssh', 'mail', 'quality'];
				Object.assign(S.speedtest, {running: true, phase: 'pages', progress: 0});
				const tick = setInterval(() => {
					const p = Math.min(1, (Date.now() - t0) / 10000);
					S.speedtest.progress = p; S.speedtest.phase = order[Math.min(order.length - 1, Math.floor(p * order.length))];
					if (p >= 1) { clearInterval(tick); S.speedtest.results.unshift({t: now(), network: net, ...(scenario === 'phone' ? ground() : plane())}); S.speedtest.running = false; }
				}, 250);
				break;
			}
			case 'login_stop': { S.login = null; const u = S.uplinks.find(x => x.state === 'login'); if (u) { u.state = 'online'; u.connections = 6; } break; }
			case 'settings': Object.assign(S.settings, b); break;
			case 'shared': {
				const n = S.networks.shared;
				n.enabled = b.enabled;
				if (b.enabled && !n.keyed) { n.keyed = true; return {ok: true, password: 'tram-glow-kite'}; }
				break;
			}
			case 'wifi': S.wifi = b.enabled; break;
			case 'device': {
				const d = dev();
				if ('reserved' in b) { d.reserved = b.reserved; d.reserved_ip = b.reserved ? (b.reserved_ip || d.ip) : undefined; }
				if ('reserved_ip' in b && d.reserved) { d.reserved_ip = b.reserved_ip; if (d.online) d.ip = b.reserved_ip; }
				if ('paused' in b) d.paused = b.paused;
				if (b.name) d.name = b.name;
				break;
			}
			case 'forget': S.devices = S.devices.filter(d => d.mac !== b.mac); break;
			case 'forget_network': S.known_networks = S.known_networks.filter(n => n !== b.ssid); S.uplinks.forEach(u => { if (u.ssid === b.ssid) { u.ssid = ''; u.state = 'down'; } }); break;
			case 'network': {
				const sh = S.networks.shared;
				if (b.net === 'home') { S.networks.home.ssid = b.ssid; if (!sh.custom_name) sh.ssid = follow(sh.exit); }
				else if (b.ssid) { sh.custom_name = b.ssid !== follow(sh.exit); sh.ssid = b.ssid; }
				break;
			}
			case 'shared_exit': {
				const sh = S.networks.shared;
				if (!S.exits.some(e => e.id === b.exit)) fail('Unknown exit.');
				sh.exit = b.exit;
				if (!sh.custom_name) sh.ssid = follow(b.exit);
				break;
			}
			case 'try_again': S.reach = 'ok'; S.reach_vpn = null; S.diag.carriers = 12; S.latency.now_ms = 640; S.uplinks[0].state = 'online'; break;
			case 'use_direct': if (S.reach !== 'blocked') fail('Satmux is connected.'); S.reach = 'direct'; S.uplinks[0].state = 'online'; break;
			case 'use_vpn': {
				if (S.reach !== 'blocked') fail('Satmux is connected.');
				const v = S.vpns.find(x => x.id === b.id) || fail('Unknown VPN.');
				S.reach = 'direct'; S.reach_vpn = v.name; S.uplinks[0].state = 'online';
				break;
			}
			case 'lan': {
				const oldp = S.lan.router_ip.replace(/\.\d+$/, '.'), newp = b.router_ip.replace(/\.\d+$/, '.');  // gitleaks:allow
				S.devices.forEach(d => { if (d.network !== 'home') return; if (d.ip) d.ip = d.ip.replace(oldp, newp); if (d.reserved_ip) d.reserved_ip = d.reserved_ip.replace(oldp, newp); });
				Object.assign(S.lan, b);  // gitleaks:allow
				break;
			}
			case 'password': break;
			case 'restart': case 'update': break;
			case 'erase': load('setup'); break;
			case 'join': { const w = S.uplinks[0]; w.ssid = b.ssid; w.secure = !!b.pass; w.state = 'portal'; w.connections = 0; if (!S.known_networks.includes(b.ssid)) S.known_networks.push(b.ssid); break; }
			case 'setup_wifi': S.networks.home.ssid = b.home_ssid; S.networks.shared = {ssid: b.home_ssid + '-home', enabled: false, available: false, exit: 'home', custom_name: false}; S.setup.step = 2; break;
			case 'profile': S.has_profile = true; S.networks.shared.available = true; S.setup.step = Math.max(S.setup.step, 3); break;
			case 'setup_done': S.setup.step = 4; break;
			case 'signin': break;
			default: fail('Unknown action');
			}
			return {ok: true};
		},
		renderBar() {
			const bar = document.getElementById('demo');
			if (bar.dataset.on === scenario) return;
			bar.dataset.on = scenario;
			bar.className = 'demo';
			bar.innerHTML = '<span>Demo</span>' + Object.entries(scenarios).map(([k, v]) => `<button type="button" data-demo="${k}" aria-pressed="${k === scenario}">${v}</button>`).join('');
		},
	};
	document.addEventListener('click', e => {
		const b = e.target.closest('[data-demo]');
		if (!b) return;
		load(b.dataset.demo);
		location.hash = '#';
		document.getElementById('demo').dataset.on = '';
		if (window.satmuxRefresh) window.satmuxRefresh();
	});
	load(new URLSearchParams(location.search).get('demo') || 'plane');
})();
