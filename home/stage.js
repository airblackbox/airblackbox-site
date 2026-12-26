// The flight: sky, airliner and the recorder in its tail. All drawn from code, driven by two numbers:
//   pose  0..5  where the visitor is in the story (scroll)
//   burst 0..1  whether the page's chain is broken (tampering)
import * as T from './vendor/three.module.min.js';

const ORANGE = 0xff6418, INK = 0x141210;
const rnd = (() => { let s = 7; return () => (s = (s * 16807) % 2147483647) / 2147483647; })();
const mix = (a, b, t) => a + (b - a) * t;
const ease = t => t * t * (3 - 2 * t);
const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));

export function start(canvas, { still = false, onReady } = {}) {
  const r = new T.WebGLRenderer({ canvas, alpha: false, antialias: true, powerPreference: 'high-performance' });
  r.toneMapping = T.NeutralToneMapping; r.toneMappingExposure = 1.05;
  r.shadowMap.enabled = true; r.shadowMap.type = T.PCFSoftShadowMap;
  const scene = new T.Scene(), cam = new T.PerspectiveCamera(26, 1, 1, 60);
  cam.position.set(0, 0, 16);

  // Studio light: a dark room with softboxes, turned into a reflection map.
  const room = new T.Scene();
  room.add(new T.Mesh(new T.BoxGeometry(20, 20, 20), new T.MeshBasicMaterial({ color: 0x54709a, side: T.BackSide })));
  const box = (x, y, z, w, h, i) => { const m = new T.Mesh(new T.PlaneGeometry(w, h), new T.MeshBasicMaterial({ color: new T.Color(i * .94, i * .97, i), side: T.DoubleSide })); m.position.set(x, y, z); m.lookAt(0, 0, 0); room.add(m); };
  box(0, 9, 1, 14, 5, 7); box(-9, 3, 4, 3, 10, 5); box(9, 1, 5, 2, 9, 3.5); box(0, -9, 0, 14, 14, .5); box(3, 4, 9, 5, 2, 2.4);
  const pm = new T.PMREMGenerator(r); scene.environment = pm.fromScene(room, .03).texture; scene.environmentIntensity = .55;
  const sun = new T.DirectionalLight(0xfff0e0, 2.6); sun.position.set(-5, 8, 6); sun.castShadow = true;
  sun.shadow.mapSize.set(1024, 1024); sun.shadow.radius = 7; sun.shadow.bias = -.0006; sun.shadow.normalBias = .03;
  Object.assign(sun.shadow.camera, { left: -8, right: 8, top: 7, bottom: -7, near: 1, far: 26 }); scene.add(sun);

  const mat = (color, roughness = .42, metalness = 0, o = {}) => new T.MeshStandardMaterial({ color, roughness, metalness, ...o });
  const paint = mat(ORANGE, .36), paint2 = mat(0xec5a14, .42), dark = mat(INK, .38, .2), steel = mat(0xc9c6c2, .28, .95), white = mat(0xf4f3f0, .5);

  const rbox = (w, h, d, k = .1) => {
    const s = new T.Shape(), x = w / 2 - k, y = h / 2 - k;
    s.absarc(x, y, k, 0, Math.PI / 2); s.absarc(-x, y, k, Math.PI / 2, Math.PI); s.absarc(-x, -y, k, Math.PI, Math.PI * 1.5); s.absarc(x, -y, k, Math.PI * 1.5, Math.PI * 2);
    const b = Math.min(k * .6, .05), g = new T.ExtrudeGeometry(s, { depth: d - b * 2, bevelEnabled: true, bevelSize: b, bevelThickness: b, bevelOffset: -b, bevelSegments: 3, curveSegments: 6 });
    g.translate(0, 0, -(d - b * 2) / 2); return g;
  };
  const add = (p, g, m, x = 0, y = 0, z = 0) => { const o = new T.Mesh(g, m); o.position.set(x, y, z); o.castShadow = o.receiveShadow = true; p.add(o); return o; };
  const cylX = (ra, rb, l, n = 64, open = false) => new T.CylinderGeometry(ra, rb, l, n, 1, open).rotateZ(-Math.PI / 2);
  const tex = (w, h, draw) => { const c = document.createElement('canvas'); c.width = w; c.height = h; draw(c.getContext('2d'), w, h); const t = new T.CanvasTexture(c); t.colorSpace = T.SRGBColorSpace; t.anisotropy = 8; return t; };
  const face = (g, s, st = 'condensed') => { g.font = `700 ${s * .74}px B612, Arial, sans-serif`; try { g.fontStretch = st; } catch {} };

  const rec = new T.Group(); scene.add(rec);
  /* chassis */
  const base = new T.Group(); rec.add(base);
  add(base, rbox(5.7, .16, 2.3, .07), paint2, 0, -1.13);
  add(base, rbox(5.2, .3, 1.7, .08), paint, 0, -.93);
  const bolt = new T.CylinderGeometry(.075, .075, .08, 6), screws = new T.InstancedMesh(bolt, steel, 14), M = new T.Matrix4();
  for (let i = 0; i < 14; i++) screws.setMatrixAt(i, M.makeTranslation(-2.6 + (i % 7) * .866, -1.02, i < 7 ? 1.0 : -1.0)); screws.castShadow = true; base.add(screws);
  /* electronics box, with a lid that lifts to show the vault */
  add(base, rbox(1.75, 1.35, 1.9, .1), paint, -1.72, -.18);
  const lid = new T.Group(); lid.position.set(-1.72, .56, 0); base.add(lid);
  add(lid, rbox(1.83, .16, 1.98, .07), paint2);
  const bar = add(lid, new T.TorusGeometry(.36, .055, 10, 30, Math.PI), dark, 0, .1); bar.scale.y = .7;
  const vault = add(base, rbox(.95, .62, .95, .07), steel, -1.72, .2); vault.visible = false;
  add(vault, new T.CylinderGeometry(.17, .17, .1, 32).rotateX(Math.PI / 2), dark, 0, 0, .5);
  const plug = add(base, cylX(.3, .3, .3, 32), steel, -2.7, -.25); add(plug, cylX(.21, .21, .1, 32), dark, -.13);
  /* front label */
  const label = tex(1024, 700, (g, w, h) => {
    g.fillStyle = '#f4f3f0'; g.fillRect(0, 0, w, h); g.fillStyle = '#141210'; g.textBaseline = 'top';
    face(g, 235); g.fillText('AIR', 50, 34); g.fillRect(50, 272, w - 100, 14);
    face(g, 118); g.fillText('AI DECISION', 50, 318); g.fillText('RECORDER', 50, 428); face(g, 78); g.fillText('DO NOT ALTER', 50, 572);
    g.lineWidth = 26; g.strokeStyle = '#141210'; g.beginPath(); for (let i = 0; i < 6; i++) { const a = Math.PI / 6 + i * Math.PI / 3; g[i ? 'lineTo' : 'moveTo'](845 + 88 * Math.cos(a), 145 + 88 * Math.sin(a)); } g.closePath(); g.stroke(); g.beginPath(); g.arc(845, 145, 27, 0, 7); g.fill();
  });
  const lab = add(base, new T.PlaneGeometry(1.42, .97), new T.MeshStandardMaterial({ map: label, roughness: .5 }), -1.72, -.2, .953); lab.castShadow = false;

  /* memory unit: hollow cylinder */
  const SHELL = 1.5, R = .98, L = 2.75, unit = new T.Group(); unit.position.set(.62, .1, 0); base.add(unit);
  const wrap = tex(2048, 1024, (g, w, h) => {      // u = around, v = along
    g.fillStyle = '#ff6418'; g.fillRect(0, 0, w, h);
    g.fillStyle = '#f4f3f0'; g.fillRect(0, h * .1, w, h * .15); g.fillRect(0, h * .75, w, h * .15);
    g.fillStyle = '#141210'; g.textAlign = 'center'; g.textBaseline = 'middle';
    for (const u of [.12, .62]) { g.save(); g.translate(w * u, h / 2); g.rotate(-Math.PI / 2); face(g, 190); g.fillText('AIR', 0, -92); face(g, 92); g.fillText('BLACKBOX', 0, 50); g.restore(); }
  });
  const shell = add(unit, cylX(R, R, L, 96, true), new T.MeshStandardMaterial({ map: wrap, roughness: .34 }));
  shell.rotation.x = SHELL;
  add(unit, cylX(R - .07, R - .07, L, 64, true), new T.MeshStandardMaterial({ color: 0x1b1817, roughness: .7, side: T.BackSide }));
  add(unit, new T.RingGeometry(R - .07, R, 72).rotateY(Math.PI / 2), paint2, L / 2);
  add(unit, cylX(R, R, .02), paint2, -L / 2);
  for (const x of [-.95, .95]) add(base, rbox(.3, .5, 1.75, .06), paint2, .62 + x, -.72);
  /* end cap */
  const cap = new T.Group(); unit.add(cap);
  add(cap, new T.LatheGeometry([[0, .3], [.6, .3], [.86, .24], [.99, .13], [1.03, .02], [1.03, -.08], [0, -.08]].map(p => new T.Vector2(...p)), 80).rotateZ(-Math.PI / 2), paint);
  const cb = new T.InstancedMesh(new T.CylinderGeometry(.065, .065, .1, 6).rotateZ(Math.PI / 2), steel, 8);
  for (let i = 0; i < 8; i++) { const a = i / 8 * 6.283; cb.setMatrixAt(i, M.makeTranslation(.27, Math.cos(a) * .77, Math.sin(a) * .77)); } cap.add(cb);
  add(cap, cylX(.2, .2, .5, 40), steel, .5); add(cap, cylX(.205, .205, .12, 40), dark, .5);

  /* nine records, one for each section of the page */
  const plates = [];
  for (let i = 0; i < 9; i++) {
    const p = new T.Group(); unit.add(p);
    const m = mat(0x1c1918, .32, .25), t = tex(512, 512, (g, w) => { g.fillStyle = '#1c1918'; g.fillRect(0, 0, w, w); g.strokeStyle = '#ff6418'; g.lineWidth = 16; g.beginPath(); g.arc(256, 256, 214, 0, 7); g.stroke(); g.fillStyle = '#f4f3f0'; g.textAlign = 'center'; g.textBaseline = 'middle'; face(g, 300); g.fillText(i + 1, 256, 274); });
    const fm = new T.MeshStandardMaterial({ map: t, roughness: .4 }), rim = mat(0xf4f3f0, .4);
    const d = add(p, new T.CylinderGeometry(.84, .84, .15, 72), [m, fm, m]); d.rotation.set(0, Math.PI, -Math.PI / 2, 'ZYX'); d.rotation.set(0, 0, 0); d.geometry.rotateY(Math.PI / 2).rotateZ(-Math.PI / 2);
    add(p, cylX(.852, .852, .035, 72), rim);
    p.userData = { x: -L / 2 + .24 + i * .275, m: [m, fm, rim], v: [(rnd() - .3) * 2.4, (rnd() - .55) * 3.6, (rnd() - .2) * 3.2], w: [rnd() * 5 - 2.5, rnd() * 4 - 2, rnd() * 4 - 2] };
    plates.push(p);
  }

  /* the airliner: nose at +x */
  const jet = new T.Group(); scene.add(jet); const skins = [];
  const skin = (c, ro = .32, o = {}) => { const m = mat(c, ro, .05, { side: T.DoubleSide, transparent: true, ...o }); skins.push(m); return m; };
  const prof = x => { const f = (4.6 - x) / 9.2; if (f < .15) return .5 * Math.pow(1 - Math.pow(1 - f / .15, 2.1), .56); if (f > .62) { const k = (f - .62) / .38; return .5 * (1 - Math.pow(k, 1.75) * .87); } return .5; };
  const up = x => x < -1.2 ? Math.pow((-1.2 - x) / 3.4, 1.7) * .30 : x > 3.3 ? -Math.pow((x - 3.3) / 1.3, 2) * .10 : 0;
  const pts = []; for (let i = 0; i <= 110; i++) { const x = -4.6 + i / 110 * 9.2; pts.push(new T.Vector2(Math.max(.002, prof(x)), x)); }
  const fg = new T.LatheGeometry(pts, 72).rotateZ(-Math.PI / 2), fp = fg.attributes.position; for (let i = 0; i < fp.count; i++) fp.setY(i, fp.getY(i) + up(fp.getX(i))); fg.computeVertexNormals();
  const NAVY = '#14305a', hull = tex(2048, 4096, (g, w, h) => {
    g.fillStyle = '#f7f9fb'; g.fillRect(0, 0, w, h); g.fillStyle = '#b9c6d4'; g.fillRect(w * .12, 0, w * .26, h);
    const at = (u, x) => [w * u, h * (1 - (x + 4.6) / 9.2)]; g.fillStyle = '#1b2c42';
    for (const u of [.972, .528]) for (let x = -2.9; x < 3.35; x += .118) { if (Math.abs(x - .55) < .1) continue; const [a, b] = at(u, x); g.beginPath(); g.roundRect(a - 13, b - 11, 26, 22, 9); g.fill(); }
    g.strokeStyle = '#8fa0b3'; g.lineWidth = 4; for (const u of [.985, .515]) for (const x of [3.5, .55, -3.1]) { const [a, b] = at(u, x); g.strokeRect(a - 62, b - 34, 124, 68); }
    g.fillStyle = '#0c1828'; for (const sgn of [1, -1]) for (const [o, l] of [[.012, .28], [.052, .24], [.092, .17]]) { const [a, b] = at(.75 + sgn * (o + .017), 4.12 - o * 1.7); g.beginPath(); g.roundRect(a - 34, b - 44, 68, 100 * l * 4, 10); g.fill(); }
    const [a, b] = at(.93, 2.25); g.save(); g.translate(a, b); g.rotate(-Math.PI / 2); g.fillStyle = NAVY; g.textAlign = 'center'; g.textBaseline = 'middle'; g.font = '700 108px B612, Arial, sans-serif'; g.scale(1, 1.32); g.fillText('AIR BLACKBOX', 0, 0); g.restore();
  });
  const body = add(jet, fg, skin(0xffffff, .3, { map: hull }));
  // lofted wing: each station is [leading edge x, y, z, chord, thickness]
  const loft = (st, vert) => { const N = 24, P = [], I = []; for (const [x, y, z, c, t] of st) for (let i = 0; i < N; i++) { const a = i / N * 6.2832, k = .5 + .5 * Math.cos(a), th = Math.sin(a) * t * c * (.35 + .65 * Math.pow(k, .5)) * (k < .08 ? .7 : 1); P.push(x - (1 - k) * c, vert ? y : y + th, vert ? z + th : z); } const S = st.length; for (let s = 0; s < S - 1; s++) for (let i = 0; i < N; i++) { const a = s * N + i, b = s * N + (i + 1) % N; I.push(a, b, a + N, b, b + N, a + N); } for (let i = 1; i < N - 1; i++) I.push((S - 1) * N, (S - 1) * N + i, (S - 1) * N + i + 1); const g = new T.BufferGeometry(); g.setAttribute('position', new T.Float32BufferAttribute(P, 3)); g.setIndex(I); g.computeVertexNormals(); return g; };
  const wingM = skin(0xdfe6ee, .34), navyM = skin(0x14305a, .3), engM = skin(0xf3f6f9, .28), lip = skin(0xc4ccd6, .18); lip.metalness = .9; const blk = skin(0x0c1420, .6);
  for (const k of [1, -1]) {
    add(jet, loft([[1.45, -.26, .25 * k, 2.35, .07], [.62, -.17, 1.35 * k, 1.42, .062], [-1.35, .16, 4.55 * k, .5, .055]]), wingM);
    add(jet, loft([[-1.35, .16, 4.55 * k, .5, .055], [-1.52, .3, 4.72 * k, .42, .05], [-1.95, .86, 4.84 * k, .22, .045]]), navyM);
    add(jet, loft([[-3.35, .2, .1 * k, 1.0, .06], [-4.42, .36, 1.75 * k, .42, .05]]), wingM);
    const e = new T.Group(); e.position.set(1.02, -.62, 1.52 * k); jet.add(e); const ln = a => new T.LatheGeometry(a.map(p => new T.Vector2(...p)), 48).rotateZ(-Math.PI / 2);
    add(e, ln([[.17, -.78], [.24, -.5], [.31, -.1], [.325, .2], [.305, .42]]), engM); add(e, ln([[.305, .42], [.29, .475], [.262, .46], [.25, .36]]), lip); add(e, ln([[.25, .36], [.24, .2], [0, .2]]), blk); add(e, ln([[.0, .34], [.05, .27], [.07, .2]]), lip); add(e, ln([[.17, -.78], [.12, -.78], [0, -1.02]]), blk);
    add(jet, loft([[1.0, -.34, 1.52 * k, 1.25, .035], [.95, -.14, 1.52 * k, 1.1, .035]], true), wingM);
  }
  add(jet, loft([[-2.55, .28, 0, 2.0, .035], [-3.1, .62, 0, 1.42, .05], [-4.3, 2.08, 0, .68, .05]], true), navyM);
  const mm = new T.MeshBasicMaterial({ color: 0xffffff, transparent: true, side: T.DoubleSide }); skins.push(mm); for (const g of [new T.RingGeometry(.165, .225, 6, 1, Math.PI / 6), new T.CircleGeometry(.055, 24)]) for (const k of [1, -1]) { const o = new T.Mesh(g, mm); o.position.set(-3.98, 1.2, .062 * k); jet.add(o); }
  // frames under the skin, seen only when the skin goes clear
  const ribs = new T.Group(), ribM = new T.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0, depthWrite: false }); jet.add(ribs);
  for (let x = -4.3; x < 4; x += .2) { const o = new T.Mesh(new T.TorusGeometry(prof(x) * .985, .0055, 5, 60), ribM); o.rotation.y = Math.PI / 2; o.position.set(x, up(x), 0); ribs.add(o); }
  for (let i = 0; i < 12; i++) { const a = i / 12 * 6.283, c = new T.CatmullRomCurve3(Array.from({ length: 24 }, (_, j) => { const x = -4.4 + j / 23 * 8.3; return new T.Vector3(x, up(x) + Math.sin(a) * prof(x) * .985, Math.cos(a) * prof(x) * .985); })); ribs.add(new T.Mesh(new T.TubeGeometry(c, 60, .004, 4), ribM)); }

  /* sky and cloud deck, drawn behind everything */
  const nd = new Uint8Array(256 * 256); for (let i = 0; i < nd.length; i++) nd[i] = rnd() * 255; const nt = new T.DataTexture(nd, 256, 256, T.RedFormat); nt.wrapS = nt.wrapT = T.RepeatWrapping; nt.minFilter = T.LinearMipmapLinearFilter; nt.magFilter = T.LinearFilter; nt.generateMipmaps = true; nt.needsUpdate = true;
  const sky = { nt: { value: nt }, t: { value: 0 }, asp: { value: 1 }, hor: { value: .3 }, night: { value: 0 }, fog: { value: 0 }, mv: { value: 0 } };
  const back = new T.Scene(), bcam = new T.OrthographicCamera(-1, 1, 1, -1, 0, 1); back.add(new T.Mesh(new T.PlaneGeometry(2, 2), new T.ShaderMaterial({ uniforms: sky, depthTest: false, depthWrite: false, toneMapped: false, vertexShader: 'varying vec2 v;void main(){v=uv;gl_Position=vec4(position.xy,0.,1.);}', fragmentShader: `
    precision highp float; varying vec2 v; uniform sampler2D nt; uniform float t,asp,hor,night,fog,mv;
    float n(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return texture2D(nt,(i+f+.5)/256.).r;}
    float fb(vec2 p){float a=.5,s=0.;for(int i=0;i<5;i++){s+=a*n(p);p=p*2.03+vec2(17.3,9.1);a*=.5;}return s;}
    void main(){
      float y=v.y,h=max(0.,(y-hor)/(1.-hor)); vec2 c=vec2((v.x-.5)*asp,0.);
      vec3 day=mix(vec3(.96,.86,.77),mix(vec3(.56,.73,.87),mix(vec3(.21,.45,.70),vec3(.055,.19,.38),smoothstep(.35,1.,h)),smoothstep(.10,.42,h)),smoothstep(0.,.16,h));
      vec3 dusk=mix(vec3(.30,.37,.52),mix(vec3(.10,.18,.33),vec3(.028,.062,.14),smoothstep(.25,1.,h)),smoothstep(0.,.3,h));
      vec3 col=mix(day,dusk,night);
      vec2 sp=vec2(v.x*asp,y)*150.; vec2 id=floor(sp); float st=texture2D(nt,(id+.5)/256.).r; col+=night*smoothstep(.985,1.,st)*smoothstep(.42,.1,length(fract(sp)-.5))*smoothstep(.1,.5,h)*(.5+.5*sin(t*1.5+st*900.));
      // wisps high up
      float wi=fb(vec2(c.x*1.6+t*.006,y*9.))*fb(vec2(c.x*.7-t*.004,y*3.+4.)); col=mix(col,mix(vec3(1.,.95,.9),vec3(.3,.4,.58),night),smoothstep(.26,.46,wi)*.32*smoothstep(0.,.2,h)*(1.-h));
      vec3 haze=mix(vec3(.97,.89,.82),vec3(.27,.35,.50),night);
      col=mix(col,haze,.8*exp(-pow((y-hor)*13.,2.))*step(hor-.2,y));
      for(int i=0;i<8;i++){ float k=float(i)/7., base=hor+.012-pow(k,1.55)*(hor+.03), amp=mix(.020,.17,k), fr=mix(7.5,1.25,k), sd=float(i)*13.7;
        float x=c.x*fr+sd+(t*.011+mv*.35)*fr*mix(.35,1.,k); vec2 q=vec2(x,y*fr*1.5+sd);
        float bil=fb(vec2(x*1.1,sd))*1.25+.34*fb(q*2.6)+.13*fb(q*7.); float top=base+amp*(bil-.62); float ed=mix(.0025,.016,k); float cov=smoothstep(top+ed,top-ed,y);
        float dn=clamp((top-y)/(amp*1.15),0.,1.); float f=fb(q*2.4), f2=fb(q*2.4+vec2(-.20,.24)*1.4); float li=clamp((1.-dn)*.86+(f-f2)*2.6+.10,0.,1.);
        vec3 lit=mix(vec3(1.,.985,.96),vec3(.38,.48,.67),night), sh=mix(mix(vec3(.60,.71,.85),vec3(.42,.57,.76),k),vec3(.055,.10,.21),night);
        vec3 cl=mix(sh,lit,li*li*(3.-2.*li)); cl=mix(cl,haze,(1.-k)*(1.-k)*.62); col=mix(col,cl,cov); }
      float fz=fb(vec2(c.x*1.4+t*.05,y*2.2+t*.02)); vec3 fo=mix(vec3(.33,.39,.45),vec3(.47,.53,.58),fz); col=mix(col,fo,fog*(.72+.28*fz));
      col+=(n(gl_FragCoord.xy*.73)-.5)/160.; gl_FragColor=vec4(col,1.);
    }` })));
  r.autoClear = false; scene.fog = new T.FogExp2(0x68747f, 0);

  /* poses: hero, statement, plug, open, chain, vault. wide / tall screens */
  //            x     y     s     rx    ry     rz    cap  fan  lid
  const WIDE = [[2.4, -1, .01, .30, -.5, 0, 0, 0, 0], [1.72, -.18, .165, .22, -.42, .04, 0, 0, 0], [2.3, 0, 1.0, .3, .62, 0, 0, 0, 0], [1.75, .15, .86, .34, -.6, 0, 1, .18, 0], [-.35, .85, .74, .42, -.42, 0, 1.35, 1, 0], [2.4, -.25, .98, .62, -.3, 0, 0, 0, 1]];
  const TALL = [[.0, -1, .01, .34, -.6, 0, 0, 0, 0], [.02, 1.02, .105, .22, -.42, .04, 0, 0, 0], [.0, 1.35, .54, .32, .7, 0, 0, 0, 0], [-.25, 1.45, .5, .4, -.85, 0, 1, .18, 0], [-.72, 1.4, .45, .5, -.92, .0, 1.35, 1, 0], [.1, 1.1, .52, .66, -.35, 0, 0, 0, 1]];
  // plane:      x     y     s     rx    ry    rz   xray
  const PW = [[2.0, -1.5, .78, .30, -.50, .05, 0], [9.2, -.95, 2.35, .20, -.40, .04, 1], [22, 5, 2.4, .1, -.3, .1, 1]];
  const PT = [[.1, -1.72, .37, .34, -.62, .07, 0], [4.85, .52, 1.5, .20, -.40, .04, 1], [14, 5, 1.5, .1, -.3, .1, 1]];
  let W = 0, H = 0, tall = false, tp = 0, cp = 0, tb = 0, cb0 = 0, from = 0, mx = 0, my = 0, sx = 0, sy = 0, intro = still ? 1 : 0, last = 0, ratio = 0, slow = 0;
  const size = () => { const b = canvas.parentElement.getBoundingClientRect(); if (!b.width || (b.width === W && b.height === H)) return; W = b.width; H = b.height; tall = W / H < .85; ratio ||= Math.min(devicePixelRatio || 1, tall ? 1.75 : 1.4); r.setPixelRatio(ratio); r.setSize(W, H, false); cam.aspect = W / H; cam.updateProjectionMatrix(); if (still) redraw(); };
  let queued = 0; const redraw = () => { queued ||= requestAnimationFrame(() => { queued = 0; draw(0); }); };
  size(); new ResizeObserver(size).observe(canvas.parentElement);
  const ash = new T.Color(0x9d9893), ca = new T.Color(0x1c1918), cw = new T.Color(0xf4f3f0), one = new T.Color(0xffffff);

  function draw(now) {
    const t = now / 1000, dt = Math.min(.05, t - last || .016); last = t;
    if (still) { cp = Math.round(tp); cb0 = tb; } else { cp += (tp - cp) * (1 - Math.exp(-dt * 7)); cb0 += (tb - cb0) * (1 - Math.exp(-dt * (tb ? 5.5 : 4))); sx += (mx - sx) * .06; sy += (my - sy) * .06; intro = Math.min(1, intro + dt / 1.3); }
    const P = tall ? TALL : WIDE, i = Math.min(4, Math.floor(cp)), k = ease(clamp((cp - i) * 1.5 - .25)), q = P[i].map((a, j) => mix(a, P[i + 1][j], k)), b = cb0, idle = still ? 0 : Math.sin(t * .55), n = 1 - Math.pow(1 - intro, 4);
    const cx = tall ? 1 : clamp(cam.aspect / 1.6, .72, 1.12);
    rec.position.set(q[0] * cx, q[1] + idle * .05 + (1 - n) * 1.1, 0); rec.scale.setScalar(q[2] * (tall ? clamp(cam.aspect / .46, .9, 1.55) : cx) * mix(.92, 1, n));
    rec.rotation.set(q[3] + sy * .07 + b * .1, q[4] + sx * .16 + idle * .035 + (1 - n) * -.7, q[5] + b * .09);
    rec.visible = cp > .35;
    /* plane: cruise, then in to the tail, then away */
    const K = tall ? PT : PW, pi = Math.min(1, Math.floor(cp)), pk = cp >= 2 ? 1 : ease(clamp((cp - pi) * (pi ? 2.4 : 1.25) - (pi ? .15 : .1))), z = K[pi].map((a, j) => mix(a, K[pi + 1][j], pk)), bump = still ? 0 : b * Math.sin(t * 7) * .015;
    jet.visible = cp < 1.85; jet.position.set(z[0] * (tall ? 1 : cx) + (1 - n) * -5, z[1] + idle * .07 + bump + (1 - n) * -.8, 0); jet.scale.setScalar(z[2] * (tall ? clamp(cam.aspect / .46, .9, 1.55) : cx)); jet.rotation.set(z[3] + idle * .02 + sy * .05, z[4] + sx * .07, z[5] + (still ? 0 : Math.sin(t * .4) * .012), 'YXZ');
    if (cp < 2) { jet.updateMatrixWorld(true); const v = jet.localToWorld(new T.Vector3(-3.05, up(-3.05) - .02, 0)), e = pi ? pk : 0, js = jet.scale.x * .155; rec.position.lerpVectors(v, rec.position.clone(), e); rec.scale.setScalar(mix(js, rec.scale.x, e)); rec.rotation.set(mix(jet.rotation.x, rec.rotation.x, e), mix(jet.rotation.y, rec.rotation.y, e), mix(jet.rotation.z, rec.rotation.z, e)); }
    const xr = clamp((z[6] - .35) / .5), op = mix(1, .13, xr) * (pi ? 1 - pk : 1); for (const m of skins) { m.opacity = m === navyM ? mix(1, .30, xr) * (pi ? 1 - pk : 1) : op; m.depthWrite = xr < .1; } navyM.color.lerpColors(new T.Color(0x14305a), new T.Color(0x9cc3f2), xr); ribM.opacity = xr * .5 * (pi ? 1 - pk : 1); ribs.visible = xr > .01; jet.traverse(o => { if (o.isMesh) o.castShadow = xr < .1; });
    sky.t.value = still ? 0 : t; sky.asp.value = cam.aspect; sky.hor.value = mix(tall ? .27 : .27, tall ? .16 : .17, ease(clamp(cp - .9))); sky.night.value = ease(clamp((cp - .22) / .62)); sky.fog.value = b * .93; sky.mv.value = cp * .5; scene.fog.density = b * .038 * (cp < 1.6 ? 1 : .3);
    const open = Math.max(q[6], b * 1.15), fan = q[7];
    cap.position.set(L / 2 + open * mix(1.1, 3.3, fan) + b * .8, -b * .5, b * .7); cap.rotation.set(open * 1.6 + b, b * .5, -b * .5);
    lid.position.y = .56 + ease(q[8]) * .95; lid.rotation.z = ease(q[8]) * .24; vault.visible = q[8] > .01; vault.position.y = mix(.2, .72, ease(q[8]));
    plates.forEach((p, j) => {
      const u = p.userData, hit = j >= from ? 1 : 0, bb = b * hit, breathe = still ? 0 : Math.sin(t * 1.3 - j * .5) * .02 * fan;
      const line = u.x + fan * (1.05 + j * .36) + q[6] * (1 - fan) * .55 + breathe + b * (1 - hit) * .2;
      p.position.set(line + bb * (1.1 + j * .16 + u.v[0] * .5), bb * (u.v[1] * .8 + .25 + idle * .06), bb * u.v[2]);
      p.rotation.set(bb * u.w[0] + (still ? 0 : bb * t * .05), bb * u.w[1], bb * u.w[2]);
      u.m[0].color.lerpColors(ca, ash, bb); u.m[1].color.lerpColors(one, ash, bb * .4); u.m[2].color.lerpColors(cw, ash, bb);
    });
    r.clear(); r.render(back, bcam); r.clearDepth(); r.render(scene, cam);
    // Slow phone? Trade resolution for smoothness.
    if (!still && intro === 1 && ratio > 1) { slow += dt > .024 ? 1 : -1; if (slow < 0) slow = 0; if (slow > 45) { ratio = Math.max(1, ratio - .35); slow = 0; r.setPixelRatio(ratio); r.setSize(W, H, false); } }
    if (onReady) { onReady(); onReady = null; }
  }

  let on = false, id = 0, prev = 0, crawl = 0;
  // No graphics card? Frames can take a second each and freeze the page's buttons. After three in a row, hold a still picture instead.
  const loop = n => { if (!on) return; crawl = prev && n - prev > 250 ? crawl + 1 : 0; prev = n; if (crawl >= 3) { on = false; still = true; intro = 1; ratio = 1; r.setPixelRatio(1); r.setSize(W, H, false); redraw(); return; } draw(n); id = requestAnimationFrame(loop); };
  new IntersectionObserver(([e]) => { const v = e.isIntersecting; if (still) { if (v) redraw(); return; } if (v && !on && !window.__hold) { on = true; prev = 0; id = requestAnimationFrame(loop); } else if (!v) { on = false; cancelAnimationFrame(id); } }).observe(canvas);
  if (!still && matchMedia('(pointer:fine)').matches) addEventListener('pointermove', e => { mx = e.clientX / innerWidth * 2 - 1; my = e.clientY / innerHeight * 2 - 1; }, { passive: true });
  const api = { pose(p) { if (p === tp) return; const turn = Math.round(p) !== Math.round(tp); tp = p; if (still && turn) redraw(); }, burst(v, i = 0) { tb = v; if (v) from = i; if (still) redraw(); }, snap(p, v = 0, i = 0) { on = false; size(); tp = cp = p; tb = cb0 = v; from = i; intro = 1; const s = still; still = true; cp = p; draw(1000); still = s; } };
  return api;
}
