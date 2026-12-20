"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.startUi = startUi;
// LabScope web UI — Android 15 / Material You (Material Design 3) design.
// DESIGN LOCKED (2026-12-20): do not change the visual design (layout, CSS,
// colours, components) without explicit user approval. Functional changes
// only, reusing existing Material You components as-is.
//
// Design system based on Google's open-source Material Design 3
// specification and tokens (google/material-web, material-color-utilities,
// Apache-2.0): dynamic colour from a seed colour, tonal surface containers,
// pill text fields, segmented buttons, switches, sliders, assist chips,
// a large collapsing top app bar and a bottom navigation bar.
// Icons: Material Symbols outlined paths (see icons.ts, Apache-2.0),
// embedded as inline SVG so the UI works fully offline on a phone.
// Settings are persisted server-side to labscan.config.json (config.ts)
// and mirrored in localStorage for instant theme application.
const node_http_1 = __importDefault(require("node:http"));
const node_net_1 = require("node:net");
const net_1 = require("./net");
const researcher = __importStar(require("./researcher"));
const report_1 = require("./report");
const scan_1 = require("./scan");
const config_1 = require("./config");
const hist = __importStar(require("./history"));
const icons_1 = require("./icons");
const apkbuilder_1 = require("./apkbuilder");
const targets_1 = require("./targets");
const node_fs_1 = require("node:fs");
const node_path_1 = require("node:path");
function svg(name, cls = "ic") {
    return `<svg class="${cls}" viewBox="0 -960 960 960" aria-hidden="true" focusable="false"><path d="${icons_1.ICON_PATHS[name] ?? ""}"/></svg>`;
}
const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" id="metaTheme" content="#FEF7FF">
<title>LabScope — authorised lab scanner</title>
<style>
  /* Material Design 3 baseline tokens (light). Dynamic colour (JS) and
     [data-theme="dark"] findings colours override these at runtime. */
  :root{
    --primary:#6750A4; --on-primary:#FFFFFF; --primary-container:#EADDFF; --on-primary-container:#21005D;
    --secondary:#625B71; --on-secondary:#FFFFFF; --secondary-container:#E8DEF8; --on-secondary-container:#1D192B;
    --tertiary:#7D5260; --on-tertiary:#FFFFFF; --tertiary-container:#FFD8E4; --on-tertiary-container:#31111D;
    --surface:#FEF7FF; --surface-container-lowest:#FFFFFF; --surface-container-low:#F7F2FA;
    --surface-container:#F3EDF7; --surface-container-high:#ECE6F0; --surface-container-highest:#E6E0E9;
    --on-surface:#1D1B20; --on-surface-variant:#49454F;
    --outline:#79747E; --outline-variant:#CAC4D0;
    --error:#B3261E; --on-error:#FFFFFF; --error-container:#F9DEDC; --on-error-container:#410E0B;
    --inverse-surface:#322F35; --inverse-on-surface:#F5EFF7;
    --pass:#146C2E; --pass-container:#D8F3E2; --on-pass:#0C3B1D;
    --warn:#7A5B00; --warn-container:#FFEFC2; --on-warn:#3A2E00;
    --shadow:0 1px 2px rgba(29,27,32,.16),0 4px 12px rgba(29,27,32,.10);
  }
  [data-theme="dark"]{
    --inverse-surface:#E6E0E9; --inverse-on-surface:#322F35;
    --pass:#7CE2A8; --pass-container:#14402A; --on-pass:#D2F7E1;
    --warn:#FFD166; --warn-container:#4A3A0E; --on-warn:#FFEFC0;
    --shadow:0 1px 2px rgba(0,0,0,.45),0 4px 12px rgba(0,0,0,.35);
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html{scroll-behavior:auto}
  body{margin:0;font-family:Roboto,system-ui,-apple-system,"Segoe UI",sans-serif;
    background:var(--surface);color:var(--on-surface);transition:background .25s,color .25s}
  button{font-family:inherit;touch-action:manipulation}
  :focus-visible{outline:2px solid var(--primary);outline-offset:2px}
  .ic{width:24px;height:24px;fill:currentColor;flex:0 0 auto}
  .ic.sm{width:18px;height:18px}
  .ic.lg{width:34px;height:34px}

  /* Large top app bar that compacts on scroll */
  .appbar{position:sticky;top:0;z-index:30;padding:calc(10px + env(safe-area-inset-top)) 16px 10px;
    background:var(--surface);border-bottom:1px solid transparent;transition:border-color .18s ease,box-shadow .18s ease}
  .appbar.compact{border-bottom-color:color-mix(in srgb,var(--outline-variant) 70%,transparent);box-shadow:0 10px 24px -18px rgba(0,0,0,.45)}
  .appbar-row{max-width:880px;margin:0 auto;display:flex;align-items:center;gap:12px}
  .logo{width:44px;height:44px;border-radius:14px;background:var(--primary-container);color:var(--on-primary-container);
    display:grid;place-items:center}
  .app-name{font-size:21px;font-weight:550;letter-spacing:.1px}
  .verchip{margin-left:auto;font-size:11.5px;font-weight:600;background:var(--secondary-container);
    color:var(--on-secondary-container);border-radius:99px;padding:5px 11px;white-space:nowrap}
  .page-title-wrap{max-width:880px;margin:0 auto;overflow:hidden}
  #pageTitle{font-size:26px;line-height:1.2;font-weight:450;margin:12px 2px 2px}
  .page-sub{font-size:14px;color:var(--on-surface-variant);margin:2px 2px 8px;line-height:1.45;max-height:64px;overflow:hidden;transition:opacity .18s ease,max-height .18s ease,margin .18s ease}
  .appbar.compact #pageTitle{font-weight:550}
  .appbar.compact .page-sub{opacity:0;max-height:0;margin-top:0;margin-bottom:0}
  /* Header collapse toggle: branding + titles + switch fold into one slim row.
     grid-rows 0fr/1fr = smooth, layout-cheap animation (no blur, no height guessing). */
  .ac-zone{display:grid;grid-template-rows:1fr;transition:grid-template-rows .22s ease-out}
  .appbar.collapsed .ac-zone{grid-template-rows:0fr}
  .ac-inner{overflow:hidden;min-height:0}
  .logo{transition:width .18s ease,height .18s ease,border-radius .18s ease}
  .appbar.collapsed .logo{width:32px;height:32px;border-radius:11px}
  .appbar.collapsed .logo .ic{width:22px;height:22px}
  .appbar.collapsed .verchip{display:none}
  .hdr-toggle{margin-left:6px}
  .hdr-toggle .ic{transition:transform .18s ease}
  .hdr-toggle.flipped .ic{transform:rotate(180deg)}
  #actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
  #actions .chip-btn{padding:9px 14px;font-size:13px}

  /* skip offscreen paint in long static views — keeps scrolling lag-free */
  #view-settings .card,#view-apk .card{content-visibility:auto;contain-intrinsic-size:auto 320px}
  main{max-width:880px;margin:0 auto;padding:6px 16px 128px}
  .lbl{font-size:14px;font-weight:600;margin:20px 2px 8px}
  .support{font-size:13px;color:var(--on-surface-variant);margin:8px 2px 0;line-height:1.45}

  /* Pill text field (Android 15 search-field style) */
  .textfield{display:flex;align-items:center;gap:10px;height:60px;padding:0 6px 0 16px;border-radius:28px;
    background:var(--surface-container-high);border:1.5px solid transparent;transition:background .2s,border-color .2s}
  .textfield:focus-within{background:var(--surface-container-highest);border-color:var(--primary)}
  .textfield .lead{color:var(--on-surface-variant)}
  .textfield input{flex:1;min-width:0;height:100%;border:none;outline:none;background:none;color:var(--on-surface);font-size:16px}
  .textfield input::placeholder{color:var(--on-surface-variant)}
  .iconbtn{width:42px;height:42px;border:none;border-radius:50%;background:transparent;color:var(--on-surface-variant);
    display:grid;place-items:center;cursor:pointer;flex:0 0 auto}
  .iconbtn:hover{background:var(--surface-container-highest)}
  .small-field{height:54px;border-radius:16px;padding:0 6px 0 14px;margin-top:8px}
  .field-lbl{font-size:12.5px;font-weight:600;color:var(--on-surface-variant);margin:14px 2px 0}

  /* Segmented buttons */
  .seg{display:flex;gap:4px;padding:4px;border-radius:20px;background:var(--surface-container);border:1px solid var(--outline-variant)}
  .seg button{flex:1;min-width:0;min-height:52px;border:none;border-radius:16px;background:transparent;cursor:pointer;
    color:var(--on-surface-variant);font-size:15px;font-weight:550;display:flex;align-items:center;justify-content:center;
    gap:7px;padding:6px 8px;position:relative;overflow:hidden;line-height:1.2}
  .seg button .check-ic{display:none}
  .seg button.sel{background:var(--secondary-container);color:var(--on-secondary-container)}
  .seg button.sel .check-ic{display:inline-flex}
  .seg button.sel .btn-ic{display:none}
  .seg.small button{min-height:44px;font-size:13.5px}
  /* Mode slide switch (Auto / Attack) */
  .seg button:disabled{opacity:.55;cursor:wait}

  .scanbtn{width:100%;height:58px;margin-top:18px;border:none;border-radius:29px;background:var(--primary);
    color:var(--on-primary);font-size:16.5px;font-weight:580;display:flex;align-items:center;justify-content:center;
    gap:10px;cursor:pointer;box-shadow:var(--shadow);position:relative;overflow:hidden;transition:transform .12s}
  .scanbtn:active{transform:scale(.985)}
  .scanbtn:disabled{opacity:.6;cursor:wait;box-shadow:none}

  /* Cards + list rows */
  .card{background:var(--surface-container-low);border:1px solid color-mix(in srgb,var(--outline-variant) 55%,transparent);
    border-radius:24px;padding:18px;margin-top:16px}
  .card h2{font-size:17px;font-weight:580;margin:0 0 4px;display:flex;align-items:center;gap:10px}
  .card h2 .hic{width:36px;height:36px;border-radius:12px;background:var(--primary-container);color:var(--on-primary-container);
    display:grid;place-items:center}
  .card h3{font-size:12.5px;font-weight:700;text-transform:uppercase;letter-spacing:.9px;color:var(--primary);margin:0 0 6px}
  .card .desc{font-size:13.5px;color:var(--on-surface-variant);line-height:1.5;margin:0 0 4px}
  .row{display:flex;align-items:center;gap:14px;padding:13px 2px;border-top:1px solid var(--outline-variant)}
  .row.first{border-top:none}
  .row .ric{width:42px;height:42px;border-radius:14px;background:var(--surface-container-high);color:var(--primary);
    display:grid;place-items:center;flex:0 0 auto}
  .row .rtitle{font-size:15px;font-weight:550}
  .row .rsub{font-size:12.5px;color:var(--on-surface-variant);margin-top:2px;line-height:1.45}
  .row .rsp{margin-left:auto}
  .row.attention{background:var(--warn-container);border-radius:16px;padding-left:10px;padding-right:10px}
  /* Tools: compact 4-column tile grid (4 x rows) instead of a tall list */
  .toolgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:10px}
  .toolgrid .row{flex-direction:column;align-items:center;justify-content:flex-start;gap:7px;margin:0;
    padding:12px 4px 10px;border:1px solid color-mix(in srgb,var(--outline-variant) 55%,transparent);border-top:1px solid color-mix(in srgb,var(--outline-variant) 55%,transparent);
    border-radius:18px;background:var(--surface-container-high);position:relative;
    transition:background-color .16s ease,border-color .16s ease,transform .12s ease}
  .toolgrid .row:active{transform:scale(.97)}
  .toolgrid .ric{width:38px;height:38px;border-radius:12px}
  .toolgrid .rtitle{font-size:12px;font-weight:600;line-height:1.2;text-align:center}
  .toolgrid .rsp{margin:auto 0 0}
  .toolgrid .guide-btn{position:absolute;top:3px;right:3px;width:30px;height:30px;padding:0}
  @media (max-width:360px){
    .toolgrid .switch{width:44px;height:28px}
    .toolgrid .switch .knob{width:14px;height:14px;left:4px}
    .toolgrid .switch.on .knob{left:calc(100% - 24px);width:20px;height:20px}
  }
  /* Settings: cards start unopened; tap a header to expand (fast, minimal) */
  .set-head{cursor:pointer;-webkit-tap-highlight-color:transparent}
  .set-head:focus-visible{outline:2px solid var(--primary);outline-offset:2px;border-radius:8px}
  .set-chev{margin-left:auto;display:flex;color:var(--on-surface-variant);transition:transform .18s ease}
  .card.open .set-chev{transform:rotate(180deg)}
  .set-body{display:grid;grid-template-rows:0fr;transition:grid-template-rows .2s ease-out}
  .card.open .set-body{grid-template-rows:1fr}
  .set-inner{overflow:hidden;min-height:0}

  /* M3 switch */
  .switch{width:52px;height:32px;border-radius:16px;border:2px solid var(--outline);background:transparent;
    position:relative;cursor:pointer;flex:0 0 auto;transition:background .18s,border-color .18s;padding:0}
  .switch .knob{position:absolute;top:50%;left:5px;transform:translateY(-50%);width:16px;height:16px;border-radius:50%;
    background:var(--outline);display:grid;place-items:center;transition:left .18s,width .18s,height .18s,background .18s}
  .switch .knob svg{position:absolute;width:14px;height:14px;fill:var(--surface-container-lowest);opacity:0;transition:opacity .15s}
  .switch .knob svg.off-ic{opacity:1;width:10px;height:10px;fill:var(--surface-container-high)}
  .switch.on{background:var(--primary);border-color:var(--primary)}
  .switch.on .knob{left:calc(100% - 27px);width:24px;height:24px;background:var(--on-primary)}
  .switch.on .knob svg.on-ic{opacity:1;fill:var(--primary)}
  .switch.on .knob svg.off-ic{opacity:0}

  .expandbtn{width:100%;display:flex;align-items:center;gap:12px;background:none;border:none;cursor:pointer;
    color:var(--on-surface);font-size:14.5px;font-weight:550;padding:14px 2px 2px;text-align:left}
  .expandbtn .ic{color:var(--on-surface-variant);transition:transform .2s;margin-left:auto}
  .expandbtn.open .ic{transform:rotate(180deg)}
  .adv-body{padding-top:4px}
  textarea.creds{width:100%;margin-top:8px;min-height:92px;resize:vertical;border:none;outline:none;border-radius:16px;
    background:var(--surface-container-high);color:var(--on-surface);padding:12px 14px;font-size:14px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  textarea.creds:focus{background:var(--surface-container-highest)}
  .field-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
  @media (max-width:520px){.field-grid{grid-template-columns:1fr}}

  /* Progress */
  .progress-wrap{display:none;margin-top:20px}
  .linear{height:8px;border-radius:4px;background:var(--surface-container-highest);overflow:hidden;position:relative}
  .linear::before{content:"";position:absolute;right:0;top:0;width:8px;height:100%;border-radius:4px;background:var(--primary);opacity:.45}
  .linear::after{content:"";position:absolute;top:0;left:-35%;width:35%;height:100%;border-radius:4px;background:var(--primary);
    animation:slide 1.15s infinite ease-in-out}
  @keyframes slide{0%{transform:translateX(0)}100%{transform:translateX(390%)}}
  .steps{list-style:none;margin:12px 2px 0;padding:0;display:flex;flex-direction:column;gap:7px}
  .steps li{display:flex;gap:9px;align-items:center;font-size:13.5px;color:var(--on-surface-variant);line-height:1.4}
  .steps li .sic{color:var(--primary);display:inline-flex}
  .steps li.latest{color:var(--on-surface);font-weight:550}

  /* Chips + result actions */
  #actions{display:none;gap:9px;flex-wrap:wrap;margin-top:16px}
  .chip-btn{display:inline-flex;align-items:center;gap:8px;height:38px;padding:0 16px;border-radius:11px;cursor:pointer;
    border:1px solid var(--outline-variant);background:var(--surface-container-low);color:var(--on-surface);
    font-size:13.5px;font-weight:580;position:relative;overflow:hidden}
  .chip-btn:hover{background:var(--surface-container)}
  .chip-btn .ic{color:var(--primary)}
  .btn-error{color:var(--error);border-color:color-mix(in srgb,var(--error) 45%,transparent)}
  .btn-error .ic{color:var(--error)}

  /* Results */
  .counts{display:flex;gap:8px;flex-wrap:wrap;margin-top:16px}
  .count-chip{display:inline-flex;align-items:center;gap:6px;border-radius:99px;padding:6px 13px;font-size:12.5px;font-weight:700}
  .sev-legend{display:flex;flex-wrap:wrap;gap:5px 14px;align-items:center;font-size:12px;color:var(--on-surface-variant);margin-top:10px}
  .sev-legend .chip-btn{margin-left:auto}
  .sevdot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px;vertical-align:-1px}
  .sevdot.sev-FAIL{background:var(--error)} .sevdot.sev-WARN{background:var(--warn)} .sevdot.sev-PASS{background:var(--pass)} .sevdot.sev-INFO{background:var(--on-surface-variant)}
  .finding{display:flex;gap:12px;padding:10px 0;border-top:1px solid var(--outline-variant)}
  .finding:first-of-type{border-top:none}
  .sevicon{width:35px;height:35px;border-radius:50%;display:grid;place-items:center;flex:0 0 auto}
  .sevicon .ic{width:20px;height:20px}
  .sev-PASS{background:var(--pass-container);color:var(--pass)}
  .sev-WARN{background:var(--warn-container);color:var(--warn)}
  .sev-FAIL{background:var(--error-container);color:var(--error)}
  .sev-INFO{background:var(--surface-container-highest);color:var(--on-surface-variant)}
  .f-title{font-weight:580;font-size:14.5px;line-height:1.4}
  .f-detail{color:var(--on-surface-variant);font-size:13.5px;line-height:1.45}
  .raw{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;line-height:1.55;white-space:pre-wrap;
    word-break:break-word;background:var(--surface-container);color:var(--on-surface);padding:15px;border-radius:16px;
    max-height:640px;overflow:auto;margin:8px 0 2px}
  .empty-state{text-align:center;padding:30px 20px}
  .empty-ic{width:76px;height:76px;border-radius:38px;background:var(--primary-container);color:var(--on-primary-container);
    display:grid;place-items:center;margin:0 auto 14px}
  .empty-state h2{justify-content:center}
  .empty-state p{color:var(--on-surface-variant);font-size:14px;line-height:1.55;max-width:440px;margin:6px auto 0}

  /* Settings: swatches, slider, preview */
  .swatches{display:flex;flex-wrap:wrap;gap:13px;margin-top:14px;align-items:center}
  .swatch{width:49px;height:49px;border-radius:50%;border:none;background:var(--sw);color:#fff;cursor:pointer;
    display:grid;place-items:center;position:relative;box-shadow:inset 0 0 0 1px rgba(0,0,0,.08)}
  .swatch .ic{opacity:0;transition:opacity .15s}
  .swatch.sel{box-shadow:0 0 0 3px var(--surface),0 0 0 5.5px var(--primary)}
  .swatch.sel .ic{opacity:1}
  .swatch.custom{background:conic-gradient(#f66,#fc3,#6f6,#3cf,#66f,#f6f,#f66);overflow:hidden}
  .swatch.custom input{position:absolute;inset:0;width:100%;height:100%;opacity:0;cursor:pointer}
  .preview{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:16px}
  .pv{border-radius:16px;height:66px;padding:10px;font-size:11.5px;font-weight:650;display:flex;align-items:flex-end;
    border:1px solid var(--outline-variant)}
  .pv-p{background:var(--primary);color:var(--on-primary);border:none}
  .pv-s{background:var(--secondary-container);color:var(--on-secondary-container);border:none}
  .pv-t{background:var(--tertiary-container);color:var(--on-tertiary-container);border:none}
  .pv-surf{background:var(--surface-container-high);color:var(--on-surface)}
  @media (max-width:480px){.preview{grid-template-columns:repeat(2,1fr)}}
  .valchip{font-size:12.5px;font-weight:700;background:var(--secondary-container);color:var(--on-secondary-container);
    border-radius:99px;padding:6px 12px;white-space:nowrap}
  input[type=range]{-webkit-appearance:none;appearance:none;width:100%;height:44px;background:transparent;cursor:pointer;margin:2px 0 0}
  input[type=range]::-webkit-slider-runnable-track{height:6px;border-radius:3px;background:var(--primary-container)}
  input[type=range]::-webkit-slider-thumb{-webkit-appearance:none;width:22px;height:22px;border-radius:50%;
    background:var(--primary);margin-top:-8px;box-shadow:var(--shadow)}
  input[type=range]::-moz-range-track{height:6px;border-radius:3px;background:var(--primary-container)}
  input[type=range]::-moz-range-thumb{width:22px;height:22px;border:none;border-radius:50%;background:var(--primary)}
  .range-ends{display:flex;justify-content:space-between;font-size:11.5px;color:var(--on-surface-variant);margin-top:-6px}
  code.path{font-family:ui-monospace,monospace;font-size:12.5px;background:var(--surface-container-high);
    border-radius:8px;padding:2px 7px;word-break:break-all}
  .cfg-status{font-size:12.5px;color:var(--on-surface-variant);margin-top:10px;min-height:17px}

  /* Bottom navigation bar */
  .bottomnav{position:fixed;left:0;right:0;bottom:0;z-index:40;padding:8px 14px calc(10px + env(safe-area-inset-bottom));
    background:var(--surface-container)}
  .navinner{max-width:880px;margin:0 auto;display:flex;gap:6px}
  .navinner button{flex:1;max-width:320px;margin:0 auto;background:none;border:none;cursor:pointer;padding:2px 0 0;
    display:flex;flex-direction:column;align-items:center;gap:3px;color:var(--on-surface-variant);
    font-size:12.5px;font-weight:600;position:relative;overflow:hidden;border-radius:18px}
  .navicon{width:66px;height:33px;border-radius:16.5px;display:grid;place-items:center;transition:background .2s,color .2s}
  .navinner button.sel{color:var(--on-surface)}
  .navinner button.sel .navicon{background:var(--secondary-container);color:var(--on-secondary-container)}

  @property --effort-accent { syntax:"<color>"; inherits:true; initial-value:#6750A4; }
  .effort-wrap{--effort-accent:#6750A4;position:relative;border-radius:24px;padding:18px 16px 10px;margin-top:4px;
    background:var(--surface-container-low);border:1px solid color-mix(in srgb,var(--outline-variant) 55%,transparent);
    transition:--effort-accent .45s ease}
  .effort-glow{position:absolute;left:12%;right:12%;top:2px;height:64px;border-radius:50%;background:var(--effort-accent);
    opacity:.30;filter:blur(26px);pointer-events:none}
  .effort-row{display:flex;align-items:center;gap:12px;position:relative}
  .effort-range{flex:1;--fill:50%}
  input[type=range].effort-range::-webkit-slider-runnable-track{background:linear-gradient(90deg,var(--effort-accent) 0 var(--fill),var(--surface-container-highest) var(--fill))}
  input[type=range].effort-range::-webkit-slider-thumb{background:var(--effort-accent);box-shadow:0 0 0 5px color-mix(in srgb,var(--effort-accent) 28%,transparent),0 0 20px var(--effort-accent)}
  .effort-range::-moz-range-track{background:var(--surface-container-high);height:6px;border-radius:3px}
  .effort-range::-moz-range-progress{background:var(--effort-accent);height:6px;border-radius:3px}
  .effort-range::-moz-range-thumb{background:var(--effort-accent);box-shadow:0 0 16px var(--effort-accent)}
  .effort-chip{background:color-mix(in srgb,var(--effort-accent) 24%,var(--surface-container-high));color:var(--on-surface)}
  .effort-ends{margin-top:2px}
  .effort-tick{background:none;border:none;padding:4px 2px;font-size:11.5px;color:var(--on-surface-variant);cursor:pointer;transition:color .3s ease}
  .effort-tick.on{color:var(--effort-accent);font-weight:700}
  .effort-desc{transition:opacity .18s ease,filter .18s ease,transform .18s ease}
  .effort-desc.blurring{opacity:0;filter:blur(6px);transform:translateY(3px)}
  .guide-body{font-size:14px;line-height:1.6;color:var(--on-surface-variant)}
  .dialog-backdrop{position:fixed;inset:0;z-index:60;background:rgba(20,16,28,.5);display:grid;place-items:center;padding:20px}
  .dialog-backdrop[hidden]{display:none}
  .dialog{background:var(--surface-container-high);color:var(--on-surface);border-radius:28px;padding:24px;max-width:450px;width:100%;box-shadow:var(--shadow)}
  .dialog h2{margin:12px 0 8px;font-size:22px;font-weight:550}
  .dialog p{font-size:14px;line-height:1.55;color:var(--on-surface-variant);margin:0}
  .dialog-actions{display:flex;justify-content:flex-end;gap:10px;margin-top:20px}
  .dlg-confirm{background:var(--primary)!important;color:var(--on-primary)!important;border-color:transparent!important}
  .dlg-confirm:disabled{opacity:.45}
  .linear.riskbar::before,.linear.riskbar::after{display:none}
  .riskfill{height:100%;border-radius:4px;transition:width .5s ease}
  .ai-actions{margin:6px 0 2px;padding-left:19px}
  .ai-actions li{font-size:14px;line-height:1.5;margin:4px 0}
  #snackbar{position:fixed;left:16px;right:16px;bottom:calc(96px + env(safe-area-inset-bottom));max-width:580px;margin:0 auto;
    background:var(--inverse-surface);color:var(--inverse-on-surface);border-radius:14px;padding:14px 17px;font-size:14px;
    line-height:1.45;box-shadow:var(--shadow);opacity:0;transform:translateY(10px);pointer-events:none;transition:.22s;z-index:50}
  #snackbar.show{opacity:1;transform:none}

  .ripple .rr{position:absolute;border-radius:50%;background:currentColor;opacity:.16;transform:scale(0);
    pointer-events:none;animation:rip .55s ease-out forwards}
  @keyframes rip{to{transform:scale(1);opacity:0}}
  @keyframes spin{to{transform:rotate(360deg)}}
  .scan-spin{width:36px;height:36px;border-radius:50%;border:3px solid color-mix(in srgb,var(--primary) 22%,transparent);
    border-top-color:var(--primary);animation:spin .8s linear infinite;margin:4px auto 8px}
  .scanbtn.spinning .ic{animation:spin 1.1s linear infinite}
  html[data-theme="dark"].amoled{--surface:#000;--surface-container-lowest:#000;--surface-container-low:#060607;
    --surface-container:#0B0B0D;--surface-container-high:#121215;--surface-container-highest:#17171B}
  body.density-compact .card{padding:12px;margin-top:10px;border-radius:18px}
  body.density-compact .lbl{margin:12px 2px 6px}
  body.density-compact .appbar{padding-top:calc(6px + env(safe-area-inset-top))}
  body.reduce-motion *,body.reduce-motion *::before,body.reduce-motion *::after{animation-duration:.01ms!important;transition-duration:.01ms!important}
  .dialog-backdrop:not([hidden]) .dialog{animation:dlgIn .22s ease-out}
  @keyframes dlgIn{from{opacity:0;transform:scale(.95)}to{opacity:1;transform:none}}
  .terms-accept{border-radius:999px;padding:13px 30px;font-size:15px;font-weight:600;letter-spacing:.2px}
  body.text-small{font-size:14px}
  body.text-large{font-size:18px}
  .chip-btn.sel{background:var(--secondary-container);color:var(--on-secondary-container)}
  .slide-switch{position:relative;display:flex;background:var(--secondary-container);border-radius:999px;padding:4px;margin:6px 0 2px;max-width:340px}
  .slide-thumb{position:absolute;top:4px;bottom:4px;left:4px;width:calc(50% - 4px);background:var(--primary);border-radius:999px;transition:transform .22s cubic-bezier(.2,0,0,1);z-index:0}
  .slide-switch.apk .slide-thumb{transform:translateX(100%)}
  .slide-btn{position:relative;z-index:1;flex:1;min-height:42px;border:none;background:transparent;cursor:pointer;border-radius:999px;display:flex;align-items:center;justify-content:center;gap:7px;font-size:14.5px;font-weight:600;color:var(--on-surface-variant);transition:color .18s ease}
  .slide-btn.sel{color:var(--on-primary)}
  .slide-btn:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
  footer{max-width:880px;margin:20px auto 0;font-size:12px;color:var(--on-surface-variant);text-align:center;line-height:1.5}
  @media (prefers-reduced-motion:reduce){*{animation-duration:.01ms!important;transition-duration:.01ms!important}}
</style>
</head>
<body>
<header class="appbar" id="appbar">
  <div class="appbar-row">
    <div class="logo">${svg("radar", "ic lg")}</div>
    <div class="app-name">LabScope</div>
    <span class="verchip">Material You · Android 15</span>
    <button type="button" class="iconbtn hdr-toggle flipped" id="hdrToggle" aria-label="Collapse header" aria-expanded="true">${svg("expand_more", "ic sm")}</button>
  </div>
  <div class="ac-zone" id="hdrZone">
    <div class="ac-inner">
      <div class="slide-switch" id="viewSwitch" role="tablist" aria-label="Main view">
        <span class="slide-thumb"></span>
        <button type="button" class="slide-btn ripple sel" data-view="scan" role="tab" aria-selected="true">${svg("radar", "ic sm")}<span>Scan</span></button>
        <button type="button" class="slide-btn ripple" data-view="apk" role="tab" aria-selected="false">${svg("bug_report", "ic sm")}<span>APK Builder</span></button>
      </div>
      <div class="page-title-wrap">
        <h1 id="pageTitle">Scan a target</h1>
        <p class="page-sub" id="pageSub">Paste a website URL, domain or IP. Only scan systems you own or have permission to test.</p>
      </div>
    </div>
  </div>
</header>

<main>
  <!-- ============ SCAN VIEW ============ -->
  <section id="view-scan">
    <div class="card" id="hackCard">
      <h2><span class="hic">${svg("swords")}</span> Autonomous hacker</h2>
      <p class="desc">Human-in-the-loop: pick the mode here. The <b>Tools card switches</b> decide exactly which tools run — in every scan and every autonomous hack. LabScope then runs the whole kill chain itself: recon, attack surface, exploitation, credential strikes, penetration verdict. Authorised lab targets only (one-time confirmation, like Max).</p>
      <div class="seg small" id="hackModeSeg" role="group" aria-label="Hacker mode">
        <button type="button" class="ripple" data-value="off"><span class="check-ic">${svg("check", "ic sm")}</span><span>Scan normally</span></button>
        <button type="button" class="ripple" data-value="focused"><span class="check-ic">${svg("check", "ic sm")}</span><span>Focused</span></button>
        <button type="button" class="ripple" data-value="aggressive"><span class="check-ic">${svg("check", "ic sm")}</span><span>Aggressive</span></button>
        <button type="button" class="ripple" data-value="full"><span class="check-ic">${svg("check", "ic sm")}</span><span>Full</span></button>
      </div>
    </div>
    <div class="card" id="attackPanel">
      <h2><span class="hic">${svg("upload")}</span> Report import</h2>
      <p class="desc">Import a past report — its findings get struck first on authorised targets.</p>
      <div style="display:flex;gap:9px;flex-wrap:wrap;margin-top:10px">
        <label class="chip-btn ripple" for="attackFile" style="cursor:pointer">${svg("upload", "ic sm")} Import report file</label>
        <input type="file" id="attackFile" accept=".json,.md,.txt,.log,application/json,text/markdown,text/plain" style="display:none">
        <button type="button" class="chip-btn ripple" id="attackClearBtn" hidden>Clear import</button>
      </div>
      <div class="cfg-status" id="attackStatus">No report imported.</div>
    </div>

    <div class="lbl">Target</div>
    <div class="textfield" id="targetField">
      <span class="lead">${svg("search")}</span>
      <textarea id="target" rows="2" autocomplete="off" spellcheck="false" style="width:100%;border:none;outline:none;background:transparent;font:inherit;resize:vertical;min-height:52px"
             placeholder="Scope: one target per line &#10;https://lab.local, example.com, 10.0.0.5 or 10.0.0.0/28"></textarea>
      <button type="button" class="iconbtn" id="clearBtn" aria-label="Clear target" style="display:none">${svg("close", "ic sm")}</button>
    </div>

    <div class="lbl">Effort bar</div>
    <div class="effort-wrap" id="effortWrap">
      <div class="effort-glow" aria-hidden="true"></div>
      <div class="effort-row">
        <input type="range" id="effortBar" class="effort-range" min="1" max="3" step="0.01" value="2" aria-label="Effort level">
        <span class="valchip effort-chip" id="effortVal">Medium</span>
      </div>
      <div class="range-ends effort-ends">
        <button type="button" class="effort-tick" data-effort="1">Lite · fast recon</button>
        <button type="button" class="effort-tick" data-effort="2">Medium</button>
        <button type="button" class="effort-tick" data-effort="3">Max · + brute force</button>
      </div>
    </div>
    <p class="support effort-desc" id="effortDesc">Medium · Deeper recon with the full port scan and TLS audit.</p>

    <button type="button" class="scanbtn ripple" id="scanBtn">${svg("radar")}<span id="scanBtnTxt">Scan target</span></button>

    <div class="card" id="toolsCard">
      <h2><span class="hic">${svg("tune")}</span> Tools<span class="valchip" id="toolsCount"></span></h2>
      <div class="toolgrid">
      <div class="row first">
        <span class="ric">${svg("language")}</span>
        <div><div class="rtitle">WHOIS + IP info</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="whois" aria-label="Guide: WHOIS + IP info">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolWhois" role="switch" aria-checked="true" aria-label="WHOIS + IP info"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("lock")}</span>
        <div><div class="rtitle">TLS certificate audit</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="tls" aria-label="Guide: TLS certificate audit">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolTls" role="switch" aria-checked="true" aria-label="TLS certificate audit"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("speed")}</span>
        <div><div class="rtitle">Deep HTTP fingerprint</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="deep" aria-label="Guide: Deep HTTP fingerprint">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolDeep" role="switch" aria-checked="true" aria-label="Deep HTTP fingerprint"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("warning")}</span>
        <div><div class="rtitle">Exposure probes</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="exposure" aria-label="Guide: Exposure probes">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolExposure" role="switch" aria-checked="true" aria-label="Exposure probes"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("manage_search")}</span>
        <div><div class="rtitle">Smart follow-up probes</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="smart" aria-label="Guide: Smart follow-up probes">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolSmart" role="switch" aria-checked="true" aria-label="Smart follow-up probes"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("dns")}</span>
        <div><div class="rtitle">Subdomain brute force</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="subs" aria-label="Guide: Subdomain brute force">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolSubs" role="switch" aria-checked="true" aria-label="Subdomain brute force"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("search")}</span>
        <div><div class="rtitle">Path discovery</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="paths" aria-label="Guide: Path discovery">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolPaths" role="switch" aria-checked="true" aria-label="Path discovery"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("key")}</span>
        <div><div class="rtitle">Lab login test</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="login" aria-label="Guide: Lab login test">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolLogin" role="switch" aria-checked="false" aria-label="Lab login test"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("radar")}</span>
        <div><div class="rtitle">UDP packet scan</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="udp" aria-label="Guide: UDP packet scan">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolUdp" role="switch" aria-checked="true" aria-label="UDP packet scan"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("bolt")}</span>
        <div><div class="rtitle">Active attack probes</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="active" aria-label="Guide: Active attack probes">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolActive" role="switch" aria-checked="false" aria-label="Active attack probes"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("bug_report")}</span>
        <div><div class="rtitle">Reverse engineering</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="reverse" aria-label="Guide: Reverse engineering">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolReverse" role="switch" aria-checked="true" aria-label="Reverse engineering"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("smart_toy")}</span>
        <div><div class="rtitle">AI multi planned attacking</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="aiattack" aria-label="Guide: AI multi planned attacking">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolAiAttack" role="switch" aria-checked="true" aria-label="AI multi planned attacking"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("psychology")}</span>
        <div><div class="rtitle">LLM researcher</div><div class="rsub" id="toolLlmMode">Auto all</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="llm" aria-label="Guide: LLM researcher">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolLlm" role="switch" aria-checked="false" aria-label="LLM researcher"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("language")}</span>
        <div><div class="rtitle">Tech fingerprint</div><div class="rsub">Stack + version + SRI detection</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolTechFp" role="switch" aria-checked="true" aria-label="Tech fingerprint"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("verified_user")}</span>
        <div><div class="rtitle">Certificate intelligence</div><div class="rsub">Validity, trust, SAN recon</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolCertIntel" role="switch" aria-checked="true" aria-label="Certificate intelligence"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("lock")}</span>
        <div><div class="rtitle">TLS protocol matrix</div><div class="rsub">TLS 1.0 / 1.1 / 1.2 / 1.3 support</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolTlsDeep" role="switch" aria-checked="true" aria-label="TLS protocol matrix"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("shield")}</span>
        <div><div class="rtitle">Header strength</div><div class="rsub">CSP / HSTS / cookie quality</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolHeaderQ" role="switch" aria-checked="true" aria-label="Header strength"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("login")}</span>
        <div><div class="rtitle">Email security</div><div class="rsub">SPF / DMARC / DKIM + SMTP probe</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolEmailSec" role="switch" aria-checked="true" aria-label="Email security"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("dns")}</span>
        <div><div class="rtitle">DNS security</div><div class="rsub">Zone transfer + open resolver</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolDnsSec" role="switch" aria-checked="true" aria-label="DNS security"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("bug_report")}</span>
        <div><div class="rtitle">Service exposure</div><div class="rsub">Redis / Mongo / ES / MySQL / VNC / RDP / NTP…</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolSvcExp" role="switch" aria-checked="true" aria-label="Service exposure"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("manage_search")}</span>
        <div><div class="rtitle">Directory listing</div><div class="rsub">Autoindex detection</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolDirList" role="switch" aria-checked="true" aria-label="Directory listing"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("search")}</span>
        <div><div class="rtitle">Well-known &amp; robots</div><div class="rsub">security.txt + robots/sitemap mining</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolWellKnown" role="switch" aria-checked="true" aria-label="Well-known and robots"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("restart_alt")}</span>
        <div><div class="rtitle">Open redirect</div><div class="rsub">Redirector parameter scan</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolOpenRedir" role="switch" aria-checked="true" aria-label="Open redirect"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("swords")}</span>
        <div><div class="rtitle">Host header injection</div><div class="rsub">Host / X-Forwarded-* poisoning</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolHostInj" role="switch" aria-checked="true" aria-label="Host header injection"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("warning")}</span>
        <div><div class="rtitle">Mixed content</div><div class="rsub">http subresources on https pages</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolMixed" role="switch" aria-checked="true" aria-label="Mixed content"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("error")}</span>
        <div><div class="rtitle">Error verbosity</div><div class="rsub">Stack traces + debug page leaks</div></div>
        <span class="rsp"><button type="button" class="switch" id="toolErrVerb" role="switch" aria-checked="true" aria-label="Error verbosity"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("dangerous")}</span>
        <div><div class="rtitle">Full hacker</div><div class="rsub" id="toolHackerSub">Off</div></div>
        <span class="rsp" style="display:flex;align-items:center;gap:10px"><button type="button" class="iconbtn guide-btn" data-guide="hacker" aria-label="Guide: Full hacker mode">${svg("info", "ic sm")}</button><button type="button" class="switch" id="toolHacker" role="switch" aria-checked="false" aria-label="Full hacker mode"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      </div>
    </div>

    <div class="progress-wrap" id="progressWrap">
      <div class="scan-spin" id="scanSpin" role="status" aria-label="Scanning in progress"></div>
      <div class="linear" role="progressbar" aria-label="Scanning"></div>
      <ul class="steps" id="stepList"></ul>
    </div>

    <div id="actions">
      <button type="button" class="chip-btn ripple" id="copyBtn">${svg("content_copy", "ic sm")} Copy</button>
      <button type="button" class="chip-btn ripple" id="mdBtn">${svg("download", "ic sm")} .md</button>
      <button type="button" class="chip-btn ripple" id="jsonBtn">${svg("download", "ic sm")} .json</button>
    </div>

    <div id="results">
      <div class="card empty-state">
        <div class="empty-ic">${svg("radar", "ic lg")}</div>
        <h2>No scans yet</h2>
        <p>Paste a target above and tap <b>Scan target</b>. Lite gives fast recon in plain words,
        Medium goes deeper, and Max adds vulnerability tests and brute force on authorised lab targets.</p>
      </div>
    </div>
    <footer>LabScope — authorised lab / CTF auditor. Scan only systems you own or are authorised to test.</footer>
  </section>

  <!-- ============ SETTINGS VIEW ============ -->
  <!-- ============ APK BUILDER VIEW ============ -->
  <section id="view-apk" style="display:none">
    <div class="card">
      <h2><span class="hic">${svg("bug_report")}</span> APK Builder</h2>
      <p class="desc">web2apk / zip2apk / html2apk with auto healing, smart decisions and an RE self-test. Optionally inject inert lab payloads (detection-test samples) into the artifact. A real APK is produced when gradle or aapt+d8+apksigner are installed — otherwise a complete, buildable Gradle project is emitted and named in the result.</p>
      <div class="lbl" style="margin-top:8px">Source</div>
      <div class="seg small" id="apkSourceSeg" role="group" aria-label="APK source type">
        <button type="button" class="ripple" data-value="url"><span class="check-ic">${svg("check", "ic sm")}</span><span>Website URL</span></button>
        <button type="button" class="ripple" data-value="file"><span class="check-ic">${svg("check", "ic sm")}</span><span>ZIP / APK / JS</span></button>
        <button type="button" class="ripple" data-value="html"><span class="check-ic">${svg("check", "ic sm")}</span><span>HTML paste</span></button>
      </div>
      <div id="apkUrlBox" class="textfield" style="margin-top:10px">
        <span class="lead">${svg("search")}</span>
        <input id="apkUrl" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="https://lab.example or lab.local">
      </div>
      <div id="apkFileBox" style="display:none;margin-top:10px">
        <label class="chip-btn ripple" for="apkFile" style="cursor:pointer">${svg("upload", "ic sm")} Choose .zip / .apk / .js / .html file</label>
        <input type="file" id="apkFile" accept=".zip,.apk,.js,.html,.htm" style="display:none">
        <div class="cfg-status" id="apkFileStatus">No file chosen.</div>
      </div>
      <div id="apkHtmlBox" style="display:none;margin-top:10px">
        <div class="textfield"><textarea id="apkHtml" rows="5" placeholder="paste an HTML page to wrap into an APK"></textarea></div>
      </div>
      <div style="display:flex;gap:9px;margin-top:10px;flex-wrap:wrap">
        <div class="textfield" style="flex:1;min-width:160px"><input id="apkName" type="text" placeholder="App name (optional)"></div>
        <div class="textfield" style="flex:1;min-width:160px"><input id="apkPkg" type="text" placeholder="package id (optional)"></div>
      </div>
      <div class="lbl" style="margin-top:12px">Inject lab payloads (inert detection-test samples)</div>
      <div id="apkPayloads" style="display:flex;flex-wrap:wrap;gap:8px;margin-top:6px"></div>
      <button type="button" class="chip-btn ripple" id="apkBuildBtn" style="margin-top:14px;width:100%;justify-content:center">${svg("bolt", "ic sm")} <span id="apkBuildTxt">Build</span></button>
    </div>
    <div id="apkResult"></div>
  </section>

  <section id="view-settings" style="display:none">
    <div class="card" style="margin-top:2px">
      <h2><span class="hic">${svg("palette")}</span> Appearance</h2>
      <p class="desc">Material You dynamic colour — every colour on this screen is generated from one seed colour, just like Android 15.</p>
      <div class="lbl">Theme</div>
      <div class="seg small" id="themeSeg" role="group" aria-label="Theme">
        <button type="button" class="ripple" data-value="system"><span class="check-ic">${svg("check", "ic sm")}</span><span class="btn-ic">${svg("brightness_auto", "ic sm")}</span><span>System</span></button>
        <button type="button" class="ripple" data-value="light"><span class="check-ic">${svg("check", "ic sm")}</span><span class="btn-ic">${svg("light_mode", "ic sm")}</span><span>Light</span></button>
        <button type="button" class="ripple" data-value="dark"><span class="check-ic">${svg("check", "ic sm")}</span><span class="btn-ic">${svg("dark_mode", "ic sm")}</span><span>Dark</span></button>
      </div>
      <div class="lbl">Dynamic colour</div>
      <div class="swatches" id="swatches">
        <button type="button" class="swatch ripple" data-seed="#6750A4" style="--sw:#6750A4" aria-label="Baseline purple">${svg("check")}</button>
        <button type="button" class="swatch ripple" data-seed="#0061A4" style="--sw:#0061A4" aria-label="Ocean blue">${svg("check")}</button>
        <button type="button" class="swatch ripple" data-seed="#00696D" style="--sw:#00696D" aria-label="Teal">${svg("check")}</button>
        <button type="button" class="swatch ripple" data-seed="#3E7A3E" style="--sw:#3E7A3E" aria-label="Forest green">${svg("check")}</button>
        <button type="button" class="swatch ripple" data-seed="#A33B3B" style="--sw:#A33B3B" aria-label="Coral red">${svg("check")}</button>
        <button type="button" class="swatch ripple" data-seed="#7A4E9E" style="--sw:#7A4E9E" aria-label="Lavender">${svg("check")}</button>
        <label class="swatch custom" aria-label="Custom colour"><input type="color" id="customSeed" value="#6750A4"></label>
      </div>
      <div class="preview">
        <div class="pv pv-p">Primary</div>
        <div class="pv pv-s">Secondary container</div>
        <div class="pv pv-t">Tertiary container</div>
        <div class="pv pv-surf">Surface</div>
      </div>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("brightness_auto")}</span> Interface</h2>
      <div class="row first">
        <span class="ric">${svg("dark_mode")}</span>
        <div><div class="rtitle">AMOLED black</div><div class="rsub">Dark theme becomes pure black — easier on OLED screens.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setAmoledSwitch" role="switch" aria-checked="false" aria-label="AMOLED black"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("speed")}</span>
        <div><div class="rtitle">Compact density</div><div class="rsub">Tighter cards and spacing — more content on screen.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setDensitySwitch" role="switch" aria-checked="false" aria-label="Compact density"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("auto_mode")}</span>
        <div><div class="rtitle">Reduce motion</div><div class="rsub">Disable animations and transitions for a calmer, faster UI.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setMotionSwitch" role="switch" aria-checked="false" aria-label="Reduce motion"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("expand_more")}</span>
        <div><div class="rtitle">Header auto-collapse</div><div class="rsub">Compact the header automatically when you scroll down.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setHdrAutoSwitch" role="switch" aria-checked="true" aria-label="Header auto-collapse"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("tune")}</span>
        <div><div class="rtitle">Tools card starts open</div><div class="rsub">Expand the Tools card by default instead of compact.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setToolsOpenSwitch" role="switch" aria-checked="false" aria-label="Tools card starts open"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("download")}</span>
        <div><div class="rtitle">Auto-download report</div><div class="rsub">Save the .md report automatically when a scan finishes.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setAutoDlSwitch" role="switch" aria-checked="false" aria-label="Auto-download report"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("check_circle")}</span>
        <div><div class="rtitle">Completion notification</div><div class="rsub">Get a browser notification when a scan finishes.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setNotifySwitch" role="switch" aria-checked="false" aria-label="Completion notification"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="lbl">Text size</div>
      <div class="seg small" id="textScaleSeg" role="group" aria-label="Text size">
        <button type="button" class="ripple" data-value="small"><span class="check-ic">${svg("check", "ic sm")}</span><span>Small</span></button>
        <button type="button" class="ripple" data-value="normal"><span class="check-ic">${svg("check", "ic sm")}</span><span>Normal</span></button>
        <button type="button" class="ripple" data-value="large"><span class="check-ic">${svg("check", "ic sm")}</span><span>Large</span></button>
      </div>
      <div class="lbl">Auto-download format</div>
      <div class="seg small" id="autoDlFormatSeg" role="group" aria-label="Auto-download format">
        <button type="button" class="ripple" data-value="md"><span class="check-ic">${svg("check", "ic sm")}</span><span>.md</span></button>
        <button type="button" class="ripple" data-value="json"><span class="check-ic">${svg("check", "ic sm")}</span><span>.json</span></button>
        <button type="button" class="ripple" data-value="both"><span class="check-ic">${svg("check", "ic sm")}</span><span>Both</span></button>
      </div>
      <div class="lbl">Default hacker mode (AutoHack card)</div>
      <div class="seg small" id="hackDefaultSeg" role="group" aria-label="Default hacker mode">
        <button type="button" class="ripple" data-value="off"><span class="check-ic">${svg("check", "ic sm")}</span><span>Off</span></button>
        <button type="button" class="ripple" data-value="focused"><span class="check-ic">${svg("check", "ic sm")}</span><span>Focused</span></button>
        <button type="button" class="ripple" data-value="aggressive"><span class="check-ic">${svg("check", "ic sm")}</span><span>Aggressive</span></button>
        <button type="button" class="ripple" data-value="full"><span class="check-ic">${svg("check", "ic sm")}</span><span>Full</span></button>
      </div>
      <div style="margin-top:12px"><button type="button" class="chip-btn ripple" id="viewTermsBtn">${svg("info", "ic sm")} View terms of use</button></div>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("speed")}</span> Requests &amp; scope</h2>
      <div class="lbl" style="margin-top:2px">User-Agent for scan requests</div>
      <div class="textfield small-field"><span class="lead">${svg("language", "ic sm")}</span>
        <input id="uaInput" type="text" autocomplete="off" spellcheck="false" placeholder="blank = LabScope default"></div>
      <div class="row first" style="margin-top:10px">
        <span class="ric">${svg("schedule")}</span>
        <div><div class="rtitle">Request delay</div><div class="rsub">Politeness gap between scan requests. 0 = full speed.</div></div>
        <span class="rsp valchip" id="delayVal">0 ms</span>
      </div>
      <input type="range" id="delayRange" min="0" max="500" step="25" value="0" aria-label="Request delay in milliseconds">
      <div class="range-ends"><span>0 · full speed</span><span>500 ms · gentle</span></div>
      <div class="lbl">Custom scan ports</div>
      <div class="textfield small-field"><span class="lead">${svg("dns", "ic sm")}</span>
        <input id="portsInput" type="text" inputmode="numeric" autocomplete="off" spellcheck="false" placeholder="22,80,443,8080 — blank = built-in top ports"></div>
      <div class="lbl">Scope allowlist</div>
      <div class="textfield small-field"><span class="lead">${svg("lock", "ic sm")}</span>
        <input id="scopeInput" type="text" autocomplete="off" spellcheck="false" placeholder="lab.test, 10.0.0.5 — blank = no limit"></div>
      <p class="support">When set, targets outside this list are refused — a guard rail so a typo cannot hit the wrong system.</p>
      <div class="lbl">Danger zone</div>
      <div style="display:flex;gap:9px;flex-wrap:wrap">
        <button type="button" class="chip-btn ripple btn-error" id="clearAppDataBtn">${svg("restart_alt", "ic sm")} Clear app data</button>
      </div>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("tune")}</span> Scan defaults</h2>
      <p class="desc">These defaults apply to the Scan screen and to the CLI when matching flags aren’t given.</p>
      <div class="lbl">Default effort</div>
      <div class="seg small" id="defaultEffortSeg" role="group" aria-label="Default effort">
        <button type="button" class="ripple" data-value="1"><span class="check-ic">${svg("check", "ic sm")}</span><span>Lite</span></button>
        <button type="button" class="ripple" data-value="2"><span class="check-ic">${svg("check", "ic sm")}</span><span>Medium</span></button>
        <button type="button" class="ripple" data-value="3"><span class="check-ic">${svg("check", "ic sm")}</span><span>Max</span></button>
      </div>
      <div class="row" style="margin-top:8px">
        <span class="ric">${svg("schedule")}</span>
        <div><div class="rtitle">Port timeout</div>
        <div class="rsub">Per-connection probe timeout. Higher is slower but reaches more hosts.</div></div>
        <span class="rsp valchip" id="timeoutVal">900 ms</span>
      </div>
      <input type="range" id="timeoutRange" min="200" max="3000" step="100" value="900" aria-label="Port timeout in milliseconds">
      <div class="range-ends"><span>200 ms · fast</span><span>3 000 ms · thorough</span></div>
      <div class="row first" style="margin-top:6px">
        <span class="ric">${svg("dns")}</span>
        <div><div class="rtitle">Subdomain brute force</div>
        <div class="rsub">Max effort: try 264 common subdomains.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setSubSwitch" role="switch" aria-checked="true" aria-label="Subdomain brute force"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="row">
        <span class="ric">${svg("manage_search")}</span>
        <div><div class="rtitle">Path discovery</div>
        <div class="rsub">Max effort: probe 367 paths for exposed files and admin pages.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setPathsSwitch" role="switch" aria-checked="true" aria-label="Path discovery"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("schedule")}</span> Scan memory</h2>
      <p class="desc">Every scan is saved to <code class="path">labscan.history.json</code> on this device — the target, result counts and which targets were <b>cracked</b> (never passwords). A target that just finished cannot be re-run until the cooldown passes, saving time, energy and resources. The CLI blocks the run; the UI shows why and when the last run finished.</p>
      <div class="row first" style="margin-top:6px">
        <span class="ric">${svg("schedule")}</span>
        <div><div class="rtitle">Same-target cooldown</div><div class="rsub">Re-running the same target is blocked for this long after a run. 0 = off.</div></div>
        <span class="rsp valchip" id="cooldownVal">60 s</span>
      </div>
      <input type="range" id="cooldownRange" min="0" max="300" step="10" value="60" aria-label="Same-target cooldown in seconds">
      <div class="range-ends"><span>0 · off</span><span>300 s · strict</span></div>
      <div class="lbl" style="margin-top:10px">Remembered targets</div>
      <div id="historyList" class="cfg-status">No scans recorded yet.</div>
      <div style="display:flex;gap:9px;flex-wrap:wrap;margin-top:10px;align-items:center">
        <button type="button" class="chip-btn ripple" id="historyRefreshBtn">Refresh</button>
        <button type="button" class="chip-btn ripple" id="historyClearBtn">Clear scan memory</button>
      </div>
      <p class="support">Cracked targets stay marked in memory so later runs know that surface already fell. Scan memory never stores passwords — only that a crack happened and where.</p>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("dangerous")}</span> Full hacker mode</h2>
      <p class="desc">The all-out last stage, time-boxed under a minute. It takes <b>everything the scan found</b> — cracked logins, credentials harvested from exposed files, captured tokens, open ports, subdomains — and <b>replays it everywhere</b>: web logins on the target and every subdomain, FTP/Redis/SMTP AUTH, HTTP Basic and Bearer tokens against auth walls. Then it sweeps every service for unauthenticated access and fires the full web payload set. Successful replays are FAIL findings and the target is remembered as cracked.</p>
      <div class="row first" style="margin-top:6px">
        <span class="ric">${svg("dangerous")}</span>
        <div><div class="rtitle">Enable Full hacker mode</div><div class="rsub">Authorised scans only — labs and CTFs you own or have permission to test.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setHackerSwitch" role="switch" aria-checked="false" aria-label="Full hacker mode"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <p class="support">It only replays what the report already tests — just aggressively, with found secrets. Credential reuse is how real breaches spread; this stage shows whether one leaked pair topples the rest of the lab. Keep it off for targets you are not allowed to break.</p>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("key")}</span> Lab logins</h2>
      <p class="desc">Optional Max-effort test of known lab/default credentials — necessary to catch a “default password still on” in your own lab. Runs only with the authorised switch on the Scan screen, is bounded and throttled, and the login form is auto-discovered. Saved in this device’s config file.</p>
      <div class="row first" style="margin-top:6px">
        <span class="ric">${svg("login")}</span>
        <div><div class="rtitle">Enable lab login test</div>
        <div class="rsub">Max effort: try the credentials below (blank = built-in lab list).</div></div>
        <span class="rsp"><button type="button" class="switch" id="setLoginSwitch" role="switch" aria-checked="false" aria-label="Enable lab login test"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="field-lbl">Login URL (optional — blank auto-discovers /login etc.)</div>
      <div class="textfield small-field"><span class="lead">${svg("login", "ic sm")}</span>
        <input id="setLoginUrl" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="https://lab.local/login"></div>
      <div class="field-grid">
        <div><div class="field-lbl">Username field</div>
          <div class="textfield small-field"><input id="setLoginUserField" type="text" autocomplete="off" spellcheck="false" placeholder="username"></div></div>
        <div><div class="field-lbl">Password field</div>
          <div class="textfield small-field"><input id="setLoginPassField" type="text" autocomplete="off" spellcheck="false" placeholder="password"></div></div>
      </div>
      <div class="field-lbl">Lab credentials (one per line: user:password — blank uses the built-in list)</div>
      <textarea class="creds" id="setLoginCreds" rows="4" placeholder="admin:labpass123"></textarea>
      <div class="row" style="margin-top:8px">
        <span class="ric">${svg("key")}</span>
        <div><div class="rtitle">Max login attempts</div>
        <div class="rsub">Cap per Max/Attack run — the effort bar still scales below this.</div></div>
        <span class="rsp valchip" id="labLoginMaxVal">250</span>
      </div>
      <input type="range" id="labLoginMaxRange" min="10" max="250" step="10" value="250" aria-label="Maximum lab login attempts">
      <div class="range-ends"><span>10 · gentle</span><span>250 · full list</span></div>
      <p class="support">Auto-discovery reads the form’s real field names and POST target, so the fields above are only a fallback. Stored only in this device’s config file — use lab credentials only.</p>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("verified_user")}</span> Anonymity</h2>
      <p class="desc">Automatic VPN/proxy when a run starts, to cover your identity. <b>Tor auto</b> reuses a running Tor SOCKS proxy on 127.0.0.1:9150, or starts the installed <code class="path">tor</code> binary itself — on phone (Termux) and PC alike. <b>Custom</b> uses your own SOCKS5/HTTP proxy, e.g. a VPN app’s local proxy. If the proxy can’t start, the report says so loudly and the scan runs direct — never silently.</p>
      <div class="lbl">Proxy mode</div>
      <div class="seg small" id="proxyModeSeg" role="group" aria-label="Proxy mode">
        <button type="button" class="ripple" data-value="off"><span class="check-ic">${svg("check", "ic sm")}</span><span>Off</span></button>
        <button type="button" class="ripple" data-value="custom"><span class="check-ic">${svg("check", "ic sm")}</span><span>Custom proxy</span></button>
        <button type="button" class="ripple" data-value="tor-auto"><span class="check-ic">${svg("check", "ic sm")}</span><span>Tor auto</span></button>
      </div>
      <div class="field-lbl">Custom proxy URL (SOCKS5 or HTTP CONNECT)</div>
      <div class="textfield small-field"><span class="lead">${svg("dns", "ic sm")}</span>
        <input id="setProxyUrl" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="socks5://127.0.0.1:1080 or http://host:8080"></div>
      <p class="support">HTTP, TLS, port probes, WHOIS and DNS lookups (encrypted DNS-over-HTTPS, through the proxy) tunnel through it. Raw UDP packet probes stay direct — add an OS-level VPN for total cover. Every report states which mode was effective.</p>
      <div class="field-lbl">DNS-over-HTTPS endpoint (blank = dns.google; env LABSCAN_DOH_URL overrides)</div>
      <div class="textfield small-field"><span class="lead">${svg("dns", "ic sm")}</span>
        <input id="setDohUrl" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="https://dns.google/resolve"></div>
      <div style="display:flex;gap:9px;flex-wrap:wrap;margin-top:12px;align-items:center">
        <button type="button" class="chip-btn ripple" id="proxyTestBtn">${svg("bolt", "ic sm")} Test proxy</button>
        <span class="cfg-status" id="proxyTestStatus" style="margin-top:0">Tests the custom proxy URL above (in Custom mode) or Tor on 9150 (in Tor-auto mode).</span>
      </div>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("search")}</span> Results</h2>
      <div class="lbl" style="margin-top:0">Default result view</div>
      <div class="seg small" id="resultViewSeg" role="group" aria-label="Default result view">
        <button type="button" class="ripple" data-value="both"><span class="check-ic">${svg("check", "ic sm")}</span><span>Summary + details</span></button>
        <button type="button" class="ripple" data-value="summary"><span class="check-ic">${svg("check", "ic sm")}</span><span>Summary only</span></button>
        <button type="button" class="ripple" data-value="raw"><span class="check-ic">${svg("check", "ic sm")}</span><span>Raw text</span></button>
      </div>
      <div class="row" style="margin-top:8px">
        <span class="ric">${svg("schedule")}</span>
        <div><div class="rtitle">Remember last target</div>
        <div class="rsub">Re-open the UI with your previous target already in the input bar.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setRememberSwitch" role="switch" aria-checked="true" aria-label="Remember last target"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("psychology")}</span> AI researcher (LLM)</h2>
      <div class="row">
        <span class="ric">${svg("smart_toy")}</span>
        <div><div class="rtitle">Coordinate with LLM researcher</div>
        <div class="rsub">After the scan, a keyless public LLM endpoint independently analyses the findings and how hackers would exploit them. Off by default.</div></div>
        <span class="rsp"><button type="button" class="switch" id="setLlmSwitch" role="switch" aria-checked="false" aria-label="Coordinate with LLM researcher"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
      </div>
      <div class="field-lbl">LLM mode</div>
      <div class="seg small" id="llmModeSeg" role="group" aria-label="LLM mode">
        <button type="button" class="ripple" data-value="auto"><span class="check-ic">${svg("check", "ic sm")}</span><span>Auto all</span></button>
        <button type="button" class="ripple" data-value="lead"><span class="check-ic">${svg("check", "ic sm")}</span><span>Lead chain</span></button>
        <button type="button" class="ripple" data-value="coordinate"><span class="check-ic">${svg("check", "ic sm")}</span><span>Coordinate</span></button>
        <button type="button" class="ripple" data-value="scan"><span class="check-ic">${svg("check", "ic sm")}</span><span>Vuln scan</span></button>
      </div>
      <p class="support" id="llmModeDesc" style="margin-top:6px"></p>
      <div class="field-lbl">Endpoints &amp; keys \u2014 auto-rotate (empty pool = built-in Pollinations Classic)</div>
      <div id="llmPoolList"></div>
      <div class="field-lbl" style="margin-top:12px">Add endpoint \u2014 tap a preset or type your own</div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px" id="llmPresetRow"></div>
      <div class="textfield small-field"><span class="lead">${svg("language", "ic sm")}</span>
        <input id="llmNewUrl" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="https://api.openai.com/v1/chat/completions or https://text.pollinations.ai/{prompt}"></div>
      <div class="field-grid">
        <div><div class="field-lbl">Label (optional)</div>
          <div class="textfield small-field"><input id="llmNewLabel" type="text" autocomplete="off" spellcheck="false" placeholder="My endpoint"></div></div>
        <div><div class="field-lbl">Model (optional)</div>
          <div class="textfield small-field"><input id="llmNewModel" type="text" autocomplete="off" spellcheck="false" placeholder="auto by endpoint"></div></div>
      </div>
      <div class="field-lbl">API key (optional \u2014 leave blank for keyless endpoints)</div>
      <div class="textfield small-field"><span class="lead">${svg("key", "ic sm")}</span>
        <input id="llmNewKey" type="password" autocomplete="off" spellcheck="false" placeholder="sk-\u2026 (stored only in this device's config)"></div>
      <div style="display:flex;gap:9px;flex-wrap:wrap;margin-top:12px;align-items:center">
        <button type="button" class="chip-btn ripple" id="llmAddBtn">${svg("check", "ic sm")} Add endpoint</button>
        <button type="button" class="chip-btn ripple" id="llmProbeBtn">${svg("search", "ic sm")} Find keyless endpoints</button>
      </div>
      <span class="cfg-status" id="llmProbeStatus" style="margin-top:8px;display:block">LabScope tries the pool in order (rotating the start point each run) and silently moves to the next endpoint when one fails or is rate-limited.</span>
      <p class="support">Keys are saved in labscan.config.json on this device only \u2014 use only your own free-tier keys. Findings (secrets redacted) go through your proxy when proxy mode is on; if every endpoint fails, the built-in Smart analysis is used. Only enable for authorised lab targets.</p>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("settings")}</span> Configuration file</h2>
      <p class="desc">Settings save to <code class="path" id="configPath">labscan.config.json</code> on this device
      (edit it by hand, or set <code class="path">LABSCAN_CONFIG</code>). The CLI reads the same file for defaults.</p>
      <div style="display:flex;gap:9px;flex-wrap:wrap;margin-top:12px">
        <button type="button" class="chip-btn ripple" id="exportBtn">${svg("download", "ic sm")} Export</button>
        <label class="chip-btn ripple" for="importFile" style="cursor:pointer">${svg("upload", "ic sm")} Import</label>
        <input type="file" id="importFile" accept=".json,application/json" style="display:none">
        <button type="button" class="chip-btn ripple btn-error" id="resetBtn">${svg("restart_alt", "ic sm")} Reset defaults</button>
      </div>
      <div class="cfg-status" id="configStatus">Loading saved config…</div>
    </div>

    <div class="card">
      <h2><span class="hic">${svg("shield")}</span> About this design</h2>
      <p class="desc">Android 15 / Material You (Material Design 3): dynamic colour, tonal surfaces, pill fields,
      segmented buttons, switches and a bottom navigation bar — built from Google’s open-source Material
      Design 3 tokens/components (Apache-2.0) with Material Symbols icons (Apache-2.0), embedded for offline use.</p>
      <p class="desc">Brute-force phases (Max) only run on targets you confirm you are authorised to test — lab/CTF or written permission.</p>
    </div>
    <footer>LabScope · scan only systems you own or are authorised to test.</footer>
  </section>
</main>

<nav class="bottomnav" aria-label="Primary">
  <div class="navinner">
    <button type="button" class="ripple sel" data-nav="scan"><span class="navicon">${svg("radar")}</span><span>Scan</span></button>
    <button type="button" class="ripple" data-nav="settings"><span class="navicon">${svg("tune")}</span><span>Settings</span></button>
  </div>
</nav>
<div class="dialog-backdrop" id="maxDialog" hidden>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="maxDialogTitle">
    <div class="empty-ic" style="margin:0">${svg("shield", "ic lg")}</div>
    <h2 id="maxDialogTitle">Authorised target check</h2>
    <p>Max effort runs brute-force and offensive checks (discovery, lab logins, active probes). Only run them on systems you own or have written permission to test — lab/CTF targets included. This confirmation is asked only once on this device.</p>
    <div class="row first" style="margin-top:12px">
      <span class="ric">${svg("shield")}</span>
      <div><div class="rtitle">I’m authorised to test this target</div>
      <div class="rsub">You own it, or have written permission (lab / CTF).</div></div>
      <span class="rsp"><button type="button" class="switch" id="maxAuthSwitch" role="switch" aria-checked="false" aria-label="Authorised to test this target"><span class="knob">${svg("check", "ic on-ic")}${svg("close", "ic off-ic")}</span></button></span>
    </div>
    <div class="dialog-actions">
      <button type="button" class="chip-btn ripple" id="maxCancelBtn">Cancel</button>
      <button type="button" class="chip-btn ripple dlg-confirm" id="maxConfirmBtn" disabled>Confirm &amp; scan</button>
    </div>
  </div>
</div>
<div class="dialog-backdrop" id="termsDialog" hidden>
  <div class="dialog" role="alertdialog" aria-labelledby="termsTitle" aria-describedby="termsBody" style="max-width:540px;border-radius:32px">
    <h2 id="termsTitle">Terms of use</h2>
    <div id="termsBody" style="max-height:46vh;overflow:auto;font-size:13px;line-height:1.65;color:var(--on-surface-variant);background:var(--surface-container);border-radius:20px;padding:14px 18px;margin:10px 0 2px">
      <p><b>LabScope is a research and educational instrument only.</b> It exists for learning, authorised lab work, CTF practice and defensive security research.</p>
      <p>You may only scan, test, brute-force or attack systems that you <b>own</b> or have <b>explicit written permission</b> to assess. Scanning, probing or exploiting third-party systems without authorisation is illegal in most jurisdictions.</p>
      <p>The owner(s) and redistributor(s) of this software are <b>not responsible</b> for any causes, damage, incidents, abuse or legal consequences arising from what you commit against systems you do not own, nor for any misuse of this tool. You use this application <b>entirely at your own risk</b> and are solely responsible for your actions and for complying with all applicable local, national and international laws.</p>
      <p>The built-in brute-force, attack, payload and hacker features exist strictly for authorised lab/CTF environments and detection engineering. By continuing you confirm that you accept these terms in full and will use LabScope only for lawful, authorised purposes.</p>
    </div>
    <div class="dialog-actions" style="justify-content:center;margin-top:18px">
      <button type="button" class="dlg-confirm ripple terms-accept" id="termsAgreeBtn">I agree &rarr;</button>
    </div>
  </div>
</div>
<div class="dialog-backdrop" id="guideDialog" hidden>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="guideTitle">
    <div class="empty-ic" style="margin:0">${svg("info", "ic lg")}</div>
    <h2 id="guideTitle">Guide</h2>
    <div class="guide-body" id="guideBody"></div>
    <div class="dialog-actions"><button type="button" class="chip-btn ripple dlg-confirm" id="guideCloseBtn">Got it</button></div>
  </div>
</div>
<div id="snackbar" role="status"></div>

<script>
var ICON_PATHS = ${JSON.stringify(icons_1.ICON_PATHS)};
function icon(name, cls){ cls = cls || "ic sm"; return '<svg class="' + cls + '" viewBox="0 -960 960 960" aria-hidden="true"><path d="' + (ICON_PATHS[name] || "") + '"/></svg>'; }
function $(id){ return document.getElementById(id); }
function esc(s){ return String(s == null ? "" : s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/\"/g,"&quot;"); }
function storeGet(k){ try { return localStorage.getItem(k); } catch(e){ return null; } }
function storeSet(k,v){ try { if (v == null) localStorage.removeItem(k); else localStorage.setItem(k,v); } catch(e){} }

/* ---------- settings ---------- */
var DEFAULTS = { theme:"system", seed:"#6750A4", defaultEffort:2, timeoutMs:900,
  subdomains:true, paths:true, labLoginEnabled:false, labLoginCreds:"", labLoginUrl:"",
  labLoginUserField:"username", labLoginPassField:"password", whoisGeo:true, tlsAudit:true,
  deepHttp:true, exposureProbes:true, smartProbes:true, activeProbes:false, udpScan:true, reverseEngineering:true, aiAttack:true, llmResearch:false, llmEndpoint:"", llmEndpoints:[], llmNextIndex:0, llmMode:"auto", proxyMode:"off", proxyUrl:"", dohUrl:"", labLoginMaxAttempts:250, maxConfirmed:false, hackerMode:false, scanCooldownSec:60,
  rememberTarget:true, resultView:"both",
  techFingerprint:true, headerQuality:true, mixedContent:true, errorHandling:true, openRedirect:true, hostInjection:true, dirListing:true, wellKnown:true, emailSec:true, dnsSecurity:true, serviceExposure:true, certIntel:true, tlsDeep:true,
  amoledBlack:false, uiDensity:"comfortable", reduceMotion:false, headerAutoCollapse:true, toolsDefaultOpen:false, defaultHackMode:"off", autoDownloadReport:false, termsAgreed:false,
  userAgent:"", requestDelayMs:0, scanPorts:"", scanScope:"", notifyDone:false, textScale:"normal", autoDownloadFormat:"md" };
function sanitize(raw, base){
  var o = {}; var k;
  for (k in DEFAULTS) o[k] = base[k];
  if (!raw || typeof raw !== "object") return o;
  if (raw.theme === "system" || raw.theme === "light" || raw.theme === "dark") o.theme = raw.theme;
  if (typeof raw.seed === "string" && /^#[0-9a-fA-F]{6}$/.test(raw.seed)) o.seed = raw.seed.toUpperCase();
  var e = parseFloat(raw.defaultEffort); if (!isNaN(e) && e >= 1 && e <= 3) o.defaultEffort = Math.round(e * 100) / 100;
  var t = parseInt(raw.timeoutMs, 10); if (!isNaN(t)) o.timeoutMs = Math.min(5000, Math.max(200, t));
  if (typeof raw.subdomains === "boolean") o.subdomains = raw.subdomains;
  if (typeof raw.paths === "boolean") o.paths = raw.paths;
  if (typeof raw.labLoginEnabled === "boolean") o.labLoginEnabled = raw.labLoginEnabled;
  else if (typeof raw.bruteLoginDefault === "boolean") o.labLoginEnabled = raw.bruteLoginDefault;
  if (typeof raw.labLoginCreds === "string") o.labLoginCreds = raw.labLoginCreds.slice(0,20000);
  if (typeof raw.labLoginUrl === "string") o.labLoginUrl = raw.labLoginUrl.trim().slice(0,400);
  if (typeof raw.labLoginUserField === "string" && raw.labLoginUserField.trim()) o.labLoginUserField = raw.labLoginUserField.trim().slice(0,80);
  if (typeof raw.labLoginPassField === "string" && raw.labLoginPassField.trim()) o.labLoginPassField = raw.labLoginPassField.trim().slice(0,80);
  if (typeof raw.rememberTarget === "boolean") o.rememberTarget = raw.rememberTarget;
  ["whoisGeo","tlsAudit","deepHttp","exposureProbes","smartProbes","activeProbes","udpScan","reverseEngineering","aiAttack","llmResearch","maxConfirmed","hackerMode",
   "techFingerprint","headerQuality","mixedContent","errorHandling","openRedirect","hostInjection","dirListing","wellKnown","emailSec","dnsSecurity","serviceExposure","certIntel","tlsDeep",
   "amoledBlack","reduceMotion","headerAutoCollapse","toolsDefaultOpen","autoDownloadReport","termsAgreed","notifyDone"].forEach(function(k){ if (typeof raw[k] === "boolean") o[k] = raw[k]; });
  if (raw.uiDensity === "comfortable" || raw.uiDensity === "compact") o.uiDensity = raw.uiDensity;
  if (["off","focused","aggressive","full"].indexOf(raw.defaultHackMode) >= 0) o.defaultHackMode = raw.defaultHackMode;
  if (["small","normal","large"].indexOf(raw.textScale) >= 0) o.textScale = raw.textScale;
  if (["md","json","both"].indexOf(raw.autoDownloadFormat) >= 0) o.autoDownloadFormat = raw.autoDownloadFormat;
  if (typeof raw.userAgent === "string") o.userAgent = raw.userAgent.trim().slice(0,200);
  var rgap = parseInt(raw.requestDelayMs, 10); if (!isNaN(rgap)) o.requestDelayMs = Math.min(5000, Math.max(0, rgap));
  if (typeof raw.scanPorts === "string") o.scanPorts = raw.scanPorts.trim().slice(0,300);
  if (typeof raw.scanScope === "string") o.scanScope = raw.scanScope.trim().slice(0,500);
  if (raw.proxyMode === "off" || raw.proxyMode === "custom" || raw.proxyMode === "tor-auto") o.proxyMode = raw.proxyMode;
  if (typeof raw.proxyUrl === "string") o.proxyUrl = raw.proxyUrl.trim().slice(0,500);
  if (typeof raw.dohUrl === "string") o.dohUrl = raw.dohUrl.trim().slice(0,300);
  if (Array.isArray(raw.llmEndpoints)){
    o.llmEndpoints = [];
    raw.llmEndpoints.slice(0, 12).forEach(function(e2, i2){
      if (!e2 || typeof e2 !== "object") return;
      var u2 = typeof e2.url === "string" ? e2.url.trim().slice(0, 400) : "";
      if (!/^https?:\\\/\\\//i.test(u2)) return;
      o.llmEndpoints.push({
        id: typeof e2.id === "string" && e2.id ? e2.id.slice(0, 40) : ("e" + i2),
        label: (typeof e2.label === "string" && e2.label.trim() ? e2.label.trim() : "Endpoint").slice(0, 40),
        url: u2,
        apiKey: typeof e2.apiKey === "string" ? e2.apiKey.trim().slice(0, 220) : "",
        model: typeof e2.model === "string" ? e2.model.trim().slice(0, 80) : "",
        enabled: e2.enabled !== false
      });
    });
  } else if (typeof raw.llmEndpoint === "string" && raw.llmEndpoint.trim()){
    o.llmEndpoints = [{ id:"legacy", label:"Custom endpoint", url: raw.llmEndpoint.trim().slice(0, 400), apiKey:"", model:"", enabled:true }];
  }
  var lni = parseInt(raw.llmNextIndex, 10); if (!isNaN(lni)) o.llmNextIndex = Math.min(11, Math.max(0, lni));
  if (["auto","lead","coordinate","scan"].indexOf(raw.llmMode) >= 0) o.llmMode = raw.llmMode;
  if (typeof raw.llmEndpoint === "string") o.llmEndpoint = raw.llmEndpoint.trim().slice(0,400);
  var lma2 = parseInt(raw.labLoginMaxAttempts, 10); if (!isNaN(lma2)) o.labLoginMaxAttempts = Math.min(250, Math.max(10, lma2));
  var scd = parseInt(raw.scanCooldownSec, 10); if (!isNaN(scd)) o.scanCooldownSec = Math.min(3600, Math.max(0, scd));
  if (raw.resultView === "both" || raw.resultView === "summary" || raw.resultView === "raw") o.resultView = raw.resultView;
  return o;
}
var settings = sanitize(JSON.parse(storeGet("labscan-settings-v1") || "{}"), DEFAULTS);
var saveTimer = null;
function setCfgStatus(msg){ $("configStatus").textContent = msg; }
function saveSettings(){
  storeSet("labscan-settings-v1", JSON.stringify(settings));
  setCfgStatus("Saving…");
  clearTimeout(saveTimer);
  saveTimer = setTimeout(function(){
    fetch("/config", { method:"POST", headers:{ "Content-Type":"application/json" }, body:JSON.stringify(settings) })
      .then(function(r){ return r.json(); })
      .then(function(j){
        if (j.path) $("configPath").textContent = j.path;
        setCfgStatus("Saved to this device’s config file.");
      })
      .catch(function(){ setCfgStatus("Saved on this device (server config unavailable — kept in browser)."); });
  }, 350);
}
function loadSettings(){
  try {
    fetch("/config").then(function(r){ return r.json(); }).then(function(j){
      if (j && j.config){
        settings = sanitize(j.config, DEFAULTS);
        storeSet("labscan-settings-v1", JSON.stringify(settings));
        if (j.path) $("configPath").textContent = j.path;
        setCfgStatus("Loaded your saved config.");
      }
      applySettingsUI();
    }).catch(function(){ setCfgStatus("Using settings saved in this browser."); applySettingsUI(); });
  } catch(e){ applySettingsUI(); }
}

/* ---------- dynamic colour (Material You tonal palettes from a seed) ---------- */
function clamp(v,a,b){ return Math.min(b, Math.max(a, v)); }
function hexToHsl(hex){
  var n = parseInt(hex.slice(1), 16), r = ((n >> 16) & 255)/255, g = ((n >> 8) & 255)/255, b = (n & 255)/255;
  var mx = Math.max(r,g,b), mn = Math.min(r,g,b), h = 0, s = 0, l = (mx+mn)/2;
  if (mx !== mn){
    var d = mx-mn;
    s = l > 0.5 ? d/(2-mx-mn) : d/(mx+mn);
    if (mx === r) h = (g-b)/d + (g < b ? 6 : 0);
    else if (mx === g) h = (b-r)/d + 2;
    else h = (r-g)/d + 4;
    h *= 60;
  }
  return { h:h, s:s*100, l:l*100 };
}
function applyPalette(seed, dark){
  var c = hexToHsl(seed), H = c.h, S = c.s;
  function P(h,s){ return function(t){ return "hsl(" + Math.round(h) + "," + Math.round(s) + "%," + t + "%)"; }; }
  var pri = P(H, clamp(S,24,92)), sec = P(H, clamp(S*0.32,10,36)),
      ter = P((H+60)%360, clamp(S*0.55,16,64)), neu = P(H, clamp(S*0.08,4,12)),
      err = P(4, 92);
  var root = document.documentElement.style, T = {};
  if (!dark){
    T["--primary"]=pri(40); T["--on-primary"]=pri(100); T["--primary-container"]=pri(90); T["--on-primary-container"]=pri(10);
    T["--secondary"]=sec(40); T["--on-secondary"]=sec(100); T["--secondary-container"]=sec(90); T["--on-secondary-container"]=sec(10);
    T["--tertiary"]=ter(40); T["--on-tertiary"]=ter(100); T["--tertiary-container"]=ter(90); T["--on-tertiary-container"]=ter(10);
    T["--surface"]=neu(98); T["--on-surface"]=neu(10); T["--on-surface-variant"]=neu(30);
    T["--surface-container-lowest"]=neu(100); T["--surface-container-low"]=neu(96); T["--surface-container"]=neu(94);
    T["--surface-container-high"]=neu(92); T["--surface-container-highest"]=neu(90);
    T["--outline"]=neu(50); T["--outline-variant"]=neu(80);
    T["--error"]=err(40); T["--on-error"]=err(100); T["--error-container"]=err(90); T["--on-error-container"]=err(10);
  } else {
    T["--primary"]=pri(80); T["--on-primary"]=pri(20); T["--primary-container"]=pri(30); T["--on-primary-container"]=pri(90);
    T["--secondary"]=sec(80); T["--on-secondary"]=sec(20); T["--secondary-container"]=sec(30); T["--on-secondary-container"]=sec(90);
    T["--tertiary"]=ter(80); T["--on-tertiary"]=ter(20); T["--tertiary-container"]=ter(30); T["--on-tertiary-container"]=ter(90);
    T["--surface"]=neu(6); T["--on-surface"]=neu(90); T["--on-surface-variant"]=neu(80);
    T["--surface-container-lowest"]=neu(4); T["--surface-container-low"]=neu(10); T["--surface-container"]=neu(12);
    T["--surface-container-high"]=neu(16); T["--surface-container-highest"]=neu(20);
    T["--outline"]=neu(60); T["--outline-variant"]=neu(30);
    T["--error"]=err(80); T["--on-error"]=err(20); T["--error-container"]=err(30); T["--on-error-container"]=err(90);
  }
  for (var k in T) root.setProperty(k, T[k]);
  var meta = $("metaTheme"); if (meta) meta.setAttribute("content", T["--surface"]);
}
function applyTheme(){
  var dark = settings.theme === "dark" ||
    (settings.theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  applyPalette(settings.seed, dark);
}
if (window.matchMedia) window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function(){
  if (settings.theme === "system") applyTheme();
});

/* ---------- switches & segmented controls ---------- */
function paintSwitch(el, on){ el.classList.toggle("on", !!on); el.setAttribute("aria-checked", on ? "true" : "false"); }
function isOn(el){ return el.classList.contains("on"); }
function paintSeg(id, value){
  var btns = $(id).querySelectorAll("button");
  btns.forEach(function(b){ b.classList.toggle("sel", b.getAttribute("data-value") === String(value)); });
}
function bindSeg(id, cb){
  $(id).querySelectorAll("button").forEach(function(b){
    b.addEventListener("click", function(){ paintSeg(id, b.getAttribute("data-value")); cb(b.getAttribute("data-value")); });
  });
}
function bindSwitch(id, cb){
  $(id).addEventListener("click", function(){ var on = !isOn(this); paintSwitch(this, on); cb(on); });
}

/* ---------- scan state ---------- */
var state = { effort: settings.defaultEffort, hack: "off", scanning:false, done:null };
var EFFORT_DESC = {
  Lite:"Lite · Fast recon — DNS, top ports, HTTP/TLS — explained in plain words. Slide up for more coverage.",
  Medium:"Medium · Deeper recon — the port list grows smoothly with the bar, full 1,000-port scan at 2.0, plus exposure/smart probes.",
  Max:"Max · Recon + vulnerability tests + brute force. Intensity scales in from 2.0 (partial wordlists) to full at 3.0. Lab logins are configured in Settings; first Max scan asks a one-time authorised confirmation."
};
var descTimer = null;
function updateEffortUI(){
  var el = $("effortDesc");
  var txt = EFFORT_DESC[effortLabel(state.effort)] || "";
  if (!el || el.textContent === txt) return;
  el.classList.add("blurring");
  clearTimeout(descTimer);
  descTimer = setTimeout(function(){ el.textContent = txt; el.classList.remove("blurring"); }, 170);
}
var effortAnim = null;
function effortLabel(v){ return v < 1.5 ? "Lite" : v < 2.5 ? "Medium" : "Max"; }
function mixRgb(a, b, t){ return [Math.round(a[0] + (b[0]-a[0]) * t), Math.round(a[1] + (b[1]-a[1]) * t), Math.round(a[2] + (b[2]-a[2]) * t)]; }
function parseColorRgb(str){
  if (!str) return null;
  str = String(str).trim();
  if (str.charAt(0) === "#"){
    var hex = str.slice(1);
    if (hex.length !== 6) return null;
    var n = parseInt(hex, 16);
    if (isNaN(n)) return null;
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  var open = str.indexOf("("), close = str.lastIndexOf(")");
  if (open < 0 || close < 0) return null;
  var parts = str.slice(open + 1, close).split(",");
  if (parts.length < 3) return null;
  if (str.indexOf("rgb") === 0){
    return [parseInt(parts[0], 10) || 0, parseInt(parts[1], 10) || 0, parseInt(parts[2], 10) || 0];
  }
  if (str.indexOf("hsl") === 0){
    var h = (parseFloat(parts[0]) || 0) / 360;
    var s2 = parseFloat(parts[1]) / 100, l = parseFloat(parts[2]) / 100;
    function hue2rgb(pp2, q, t){ if (t < 0) t += 1; if (t > 1) t -= 1; if (t < 1/6) return pp2 + (q - pp2) * 6 * t; if (t < 1/2) return q; if (t < 2/3) return pp2 + (q - pp2) * (2/3 - t) * 6; return pp2; }
    if (s2 === 0) return [Math.round(l * 255), Math.round(l * 255), Math.round(l * 255)];
    var q2 = l < 0.5 ? l * (1 + s2) : l + s2 - l * s2, pp = 2 * l - q2;
    return [Math.round(hue2rgb(pp, q2, h + 1/3) * 255), Math.round(hue2rgb(pp, q2, h) * 255), Math.round(hue2rgb(pp, q2, h - 1/3) * 255)];
  }
  return null;
}
function effortAccent(v){
  var lite = [14, 124, 102], max = [192, 57, 43];
  var primary = parseColorRgb(getComputedStyle(document.documentElement).getPropertyValue("--primary")) || [103, 80, 164];
  var c = v < 2 ? mixRgb(lite, primary, Math.max(0, Math.min(1, v - 1))) : mixRgb(primary, max, Math.max(0, Math.min(1, v - 2)));
  return "rgb(" + c[0] + "," + c[1] + "," + c[2] + ")";
}
function effortFill(){
  var bar = $("effortBar"); if (!bar) return;
  var v = parseFloat(bar.value) || state.effort;
  bar.style.setProperty("--fill", ((v - 1) / 2 * 100) + "%");
}
function paintEffortDynamic(){
  var v = state.effort;
  effortFill();
  var chip = $("effortVal");
  if (chip) chip.textContent = effortLabel(v) + " \u00b7 " + Math.round(v / 3 * 100) + "%";
  var wrap = $("effortWrap");
  if (wrap) wrap.style.setProperty("--effort-accent", effortAccent(v));
  var lab = effortLabel(v);
  document.querySelectorAll(".effort-tick").forEach(function(t){ t.classList.toggle("on", t.textContent.indexOf(lab) === 0); });
}
function paintEffortBar(){
  var bar = $("effortBar"); if (bar) bar.value = state.effort;
  paintEffortDynamic();
}
function setEffort(n, animate){
  n = Math.round(Math.min(3, Math.max(1, n)) * 100) / 100;
  state.effort = n;
  if (animate) animateEffort(n); else paintEffortBar();
  updateEffortUI();
}
function animateEffort(to){
  var bar = $("effortBar"); if (!bar) return;
  if (effortAnim) cancelAnimationFrame(effortAnim);
  var from = parseFloat(bar.value) || state.effort, t0 = performance.now(), dur = 260;
  function frame(t){
    var pr = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - pr, 3);
    bar.value = from + (to - from) * e;
    effortFill();
    if (pr < 1) effortAnim = requestAnimationFrame(frame); else effortAnim = null;
  }
  effortAnim = requestAnimationFrame(frame);
}
$("effortBar").addEventListener("input", function(){
  // Unfixed: the bar stays exactly where left — effort is a smooth 1.00-3.00 value.
  state.effort = Math.round(Math.min(3, Math.max(1, parseFloat(this.value) || state.effort)) * 100) / 100;
  paintEffortDynamic();
  updateEffortUI();
});
document.querySelectorAll(".effort-tick").forEach(function(t){
  t.addEventListener("click", function(){ setEffort(parseInt(t.getAttribute("data-effort"), 10), true); });
});
function openMaxDialog(){
  paintSwitch($("maxAuthSwitch"), false);
  $("maxConfirmBtn").disabled = true;
  $("maxDialog").hidden = false;
}
function closeMaxDialog(){ $("maxDialog").hidden = true; }
bindSwitch("maxAuthSwitch", function(on){ $("maxConfirmBtn").disabled = !on; });
$("maxCancelBtn").addEventListener("click", closeMaxDialog);
$("maxDialog").addEventListener("click", function(e){ if (e.target === this) closeMaxDialog(); });
$("maxConfirmBtn").addEventListener("click", function(){
  settings.maxConfirmed = true; saveSettings(); closeMaxDialog(); startScan();
});
$("target").addEventListener("input", function(){ $("clearBtn").style.display = this.value ? "" : "none"; });
$("clearBtn").addEventListener("click", function(){ $("target").value = ""; $("clearBtn").style.display = "none"; $("target").focus(); });
$("target").addEventListener("keydown", function(e){ if (e.key === "Enter") startScan(); });
$("scanBtn").addEventListener("click", startScan);

var snackTimer = null;
function snack(msg){
  var el = $("snackbar"); el.textContent = msg; el.classList.add("show");
  clearTimeout(snackTimer);
  snackTimer = setTimeout(function(){ el.classList.remove("show"); }, 4200);
}
function setScanning(on){
  state.scanning = on;
  $("scanBtn").disabled = on;
  $("scanBtn").classList.toggle("spinning", !!on);
  $("scanBtnTxt").textContent = on ? "Scanning…" : (state.hack !== "off" ? "Run autonomous hack" : "Scan target");
  $("effortBar").disabled = on;
  $("progressWrap").style.display = on ? "block" : "none";
  if (on) $("stepList").innerHTML = "";
}
function addStep(msg){
  var list = $("stepList");
  var items = list.querySelectorAll("li");
  items.forEach(function(li){ li.classList.remove("latest"); });
  if (items.length && items[items.length-1].getAttribute("data-msg") === msg) return;
  var li = document.createElement("li");
  li.className = "latest"; li.setAttribute("data-msg", msg);
  li.innerHTML = '<span class="sic">' + icon("check") + "</span><span></span>";
  li.querySelector("span:last-child").textContent = msg;
  list.appendChild(li);
}
function startScan(){
  if (state.scanning) return;
  var target = $("target").value.trim();
  if (!target){ snack("Enter a website, domain or IP first."); $("target").focus(); return; }
  if ((state.effort > 2 || state.hack !== "off") && !settings.maxConfirmed){
    openMaxDialog();
    return;
  }
  var authorised = state.effort > 2 || state.hack !== "off";
  if (settings.rememberTarget) storeSet("labscan-last-target", target); else storeSet("labscan-last-target", null);
  $("actions").style.display = "none";
  state.done = null;
  $("results").innerHTML = '<div class="card empty-state"><div class="empty-ic">' + icon("radar","ic lg") +
    '</div><h2>Scanning…</h2><p>Steps stream below as work completes.</p></div>';
  setScanning(true);
  addStep("starting");
  if (settings.scanScope && settings.scanScope.trim()) {
    var allowed = settings.scanScope.split(",").map(function(x){ return x.trim().toLowerCase(); }).filter(Boolean);
    var scopeTargets = target.split(/[\\n,]/).map(function(x){ return x.trim().toLowerCase(); }).filter(Boolean);
    var outOfScope = scopeTargets.filter(function(t){
      var host = t.replace(/^[a-z]+:\\/\\//, "").split(/[\\/:?#]/)[0];
      return !allowed.some(function(a){ return host === a || host.endsWith("." + a) || host.indexOf(a) >= 0; });
    });
    if (outOfScope.length) { snack("Out of scope — refused by your allowlist: " + outOfScope.join(", ")); return; }
  }
  var payload = {
    target: target, effort: state.effort, authorised: authorised,
    autoHack: state.hack === "off" ? undefined : state.hack,
    bruteLogin: (state.effort > 2 || state.hack !== "off") && settings.labLoginEnabled,
    credsText: settings.labLoginCreds,
    loginUrl: settings.labLoginUrl,
    userField: settings.labLoginUserField,
    passField: settings.labLoginPassField,
    timeoutMs: settings.timeoutMs, subdomains: settings.subdomains, paths: settings.paths,
    whois: settings.whoisGeo, tls: settings.tlsAudit, deepHttp: settings.deepHttp,
    exposureProbes: settings.exposureProbes, smartProbes: settings.smartProbes, activeProbes: settings.activeProbes, udp: settings.udpScan,
    reverse: settings.reverseEngineering, aiAttack: settings.aiAttack, llmResearch: settings.llmResearch, llmMode: settings.llmMode || "auto", llmEndpoints: settings.llmEndpoints, llmNextIndex: settings.llmNextIndex || 0, llmEndpoint: settings.llmEndpoint, hackerMode: settings.hackerMode, proxyMode: settings.proxyMode, proxyUrl: settings.proxyUrl,
    dohUrl: settings.dohUrl,
    labLoginMax: settings.labLoginMaxAttempts,
    importedFindings: attackImport ? attackImport.findings : undefined,
    resultView: settings.resultView,
    techFingerprint: settings.techFingerprint, headerQuality: settings.headerQuality, mixedContent: settings.mixedContent,
    errorHandling: settings.errorHandling, openRedirect: settings.openRedirect, hostInjection: settings.hostInjection,
    dirListing: settings.dirListing, wellKnown: settings.wellKnown, emailSec: settings.emailSec,
    dnsSecurity: settings.dnsSecurity, serviceExposure: settings.serviceExposure, certIntel: settings.certIntel, tlsDeep: settings.tlsDeep
  };
  fetch("/scan", { method:"POST", headers:{ "Content-Type":"application/json" }, body:JSON.stringify(payload) })
    .then(function(res){
      var reader = res.body.getReader(); var dec = new TextDecoder(); var buf = "";
      function pump(){
        return reader.read().then(function(kv){
          if (kv.done) return;
          buf += dec.decode(kv.value, { stream:true });
          var parts = buf.split("\\n\\n"); buf = parts.pop() || "";
          parts.forEach(function(part){
            part.split("\\n").forEach(function(line){
              line = line.trim();
              if (line.indexOf("data: ") === 0){ try { handle(JSON.parse(line.slice(6))); } catch(e){} }
            });
          });
          return pump();
        });
      }
      return pump();
    })
    .catch(function(e){ snack("Error: " + e.message); setScanning(false); });
}
function handle(ev){
  if (ev.type === "step"){ addStep(ev.msg); }
  else if (ev.type === "done"){ state.done = ev; renderDone(ev); setScanning(false);
    if (settings.autoDownloadReport) {
      if (settings.autoDownloadFormat !== "json" && $("mdBtn")) $("mdBtn").click();
      if (settings.autoDownloadFormat !== "md" && $("jsonBtn")) $("jsonBtn").click();
    }
    if (settings.notifyDone && window.Notification) {
      try {
        if (window.Notification.permission === "granted") new window.Notification("LabScope scan complete", { body: ((state.done.counts && state.done.counts.FAIL) || 0) + " FAIL findings — open LabScope for the report." });
        else if (window.Notification.permission !== "denied") window.Notification.requestPermission().then(function(pp){ if (pp === "granted") new window.Notification("LabScope scan complete"); });
      } catch (e) {}
    }
  }
  else if (ev.type === "error"){ snack("Error: " + (ev.message || "failed")); setScanning(false); }
}
var SEV_ICON = { PASS:"check_circle", WARN:"warning", FAIL:"error", INFO:"info" };
function exploitNarrative(f){
  var t = (f.title + " " + (f.detail || "")).toLowerCase();
  if (/redis/.test(t)) return "Connects with no password, dumps every key (sessions, tokens, cached secrets) and can abuse write/CONFIG commands to reach the host. Fix: require auth, bind privately.";
  if (/elasticsearch/.test(t)) return "Queries the cluster unauthenticated and bulk-exports every index \u2014 full database theft with no SQL audit trail. Fix: enable security/auth, keep it off public networks.";
  if (/docker/.test(t)) return "Calls the Docker API unauthenticated and launches a privileged container \u2014 effectively root on the host. Fix: never expose the daemon; TLS auth or a local socket only.";
  if (/\.env|aws_|api[_-]?key|hardcoded/.test(t)) return "Harvests the leaked secret and replays it against logins, databases or cloud APIs \u2014 one file can unlock the whole stack. Fix: move secrets out of the web root and rotate everything exposed.";
  if (/ftp/.test(t)) return "Logs in anonymously to read \u2014 and possibly write \u2014 files: quiet data theft or a planted web shell. Fix: disable anonymous access.";
  if (/smtp|open relay/.test(t)) return "Sends mail through the server, borrowing its IP/domain reputation for phishing and spam. Fix: relay only for authenticated/local clients.";
  if (/memcached/.test(t)) return "Reads and poisons cached data unauthenticated; the memory service can also be abused for reflection attacks. Fix: bind to localhost/VPN only.";
  if (/snmp/.test(t)) return "Reads routing/config data with the default community string and maps the network for targeted attacks. Fix: SNMPv3 authPriv, unique community, ACLs.";
  if (/zone transfer|axfr/.test(t)) return "Downloads the entire DNS zone in one query \u2014 every host and service mapped for follow-up attacks. Fix: restrict AXFR to named secondaries.";
  if (/takeover|dangling/.test(t)) return "Claims the dangling external service behind the subdomain and hosts phishing under a trusted domain. Fix: remove or repair the dangling record.";
  if (/directory listing|index of/.test(t)) return "Browses the exposed file tree and downloads backups/configs the listing reveals. Fix: disable auto-indexing.";
  if (/tls|ssl|hsts|cipher|certificate/.test(t)) return "Downgrades or intercepts the connection (weak protocol/cipher, missing HSTS) to read or modify traffic in transit. Fix: TLS 1.2+ strong ciphers, HSTS on.";
  if (/clickjacking|x-frame|frame-ancestors|nosniff|content-security-policy|content-type-options|missing.*header|security header/.test(t)) return "Frames the site for clickjacking or sniffs content types \u2014 needs a victim visit, but chains neatly with phishing. Fix: CSP frame-ancestors / X-Frame-Options, nosniff.";
  if (/wordpress|outdated|wp-|known vulnerab|cve-/.test(t)) return "Matches the exposed version to known CVEs and fires published exploits written for exactly that release. Fix: patch/upgrade, hide version banners.";
  if (/upload/.test(t)) return "Uploads a web shell through the upload feature for remote code execution. Fix: validate type/extension server-side, store outside the web root.";
  if (/sqli|sql injection|\binjection\b/.test(t)) return "Injects SQL through form parameters to dump or modify the database behind the app. Fix: parameterized queries everywhere.";
  if (/xss|cross-site|reflected/.test(t)) return "Injects script that runs in visitors' browsers to steal sessions/cookies. Fix: output encoding + CSP.";
  if (/traversal|lfi|file inclusion/.test(t)) return "Escapes the web root with ../ sequences to read arbitrary files (configs, password files). Fix: canonicalize paths against an allowlist.";
  if (/ssrf|server-side request/.test(t)) return "Bends the server into requesting internal URLs \u2014 cloud metadata and admin panels included. Fix: allowlist destinations, block private ranges.";
  if (/credential|default password|weak.*(password|cred)|login/.test(t)) return "Logs in (or brute-forces) with valid credentials and operates as that user \u2014 full app access without exploiting a bug. Fix: strong unique passwords, MFA, rate-limit/lockout.";
  if (/capability|permission|malicious|trojan|backdoor|miner|send_sms|dynamic code|process execution/.test(t)) return "Binary red flags: embedded keys can be replayed, and dangerous APIs (SMS, dynamic code loading, process execution) suggest abusive behavior \u2014 treat the artifact as hostile. Fix: quarantine, manual RE.";
  if (/open port|service banner|\bbanner\b/.test(t)) return "Probes the service banner for known-vulnerable versions and tries default credentials. Fix: patch, close unneeded ports, change defaults.";
  return "Goes straight for this weakness, then chains it with any other FAILs above. Fix: address the finding and re-scan to verify.";
}
function aiCard(ev){
  var findings = ev.findings || [];
  var fails = findings.filter(function(f){ return f.sev === "FAIL"; });
  var warns = findings.filter(function(f){ return f.sev === "WARN"; });
  var warnCount = ev.counts && typeof ev.counts.WARN === "number" ? ev.counts.WARN : warns.length;
  var score = Math.min(100, fails.length * 20 + warnCount * 4);
  var grade = score >= 75 ? "Critical" : score >= 50 ? "High" : score >= 25 ? "Moderate" : "Low";
  var gradeColor = score >= 50 ? "var(--error)" : score >= 25 ? "var(--warn)" : "var(--pass)";
  var html = '<div class="card"><h2><span class="hic">' + icon("bolt") + "</span> Smart analysis</h2>";
  html += '<p class="desc">Risk indication <b>' + score + "/100 \u00b7 " + grade + "</b> \u2014 automatic scoring from finding severity (" + fails.length + " critical, " + warnCount + " warnings).</p>";
  html += '<div class="linear riskbar" style="margin:12px 0 6px"><div class="riskfill" style="width:' + score + "%;background:" + gradeColor + '"></div></div>';
  if (ev.summary && ev.summary.length){
    html += '<div class="lbl" style="margin-top:12px">Attacker’s view (plain words)</div><ul class="ai-actions">';
    ev.summary.forEach(function(sm){ html += "<li>" + esc(sm) + "</li>"; });
    html += "</ul>";
  }
  if (ev.analyst && ev.analyst.chains && ev.analyst.chains.length){
    html += '<div class="lbl" style="margin-top:12px">Attack chains (offensive analyst)</div><ul class="ai-actions">';
    ev.analyst.chains.forEach(function(c){ html += "<li><b>" + esc(c.name) + "</b> (" + esc(c.confidence) + ") \u2014 " + esc(c.impact) + "</li>"; });
    html += "</ul>";
  }
  if (ev.analyst && ev.analyst.nextActions && ev.analyst.nextActions.length){
    html += '<div class="lbl" style="margin-top:12px">Smart next actions</div><ul class="ai-actions">';
    ev.analyst.nextActions.forEach(function(a){ html += "<li>" + esc(a) + "</li>"; });
    html += "</ul>";
  }
  function sevLi(f){ return "<li><b>" + esc(f.sev) + "</b> " + esc(f.title) + (f.detail ? " \u2014 " + esc(f.detail) : "") + "</li>"; }
  html += '<div class="lbl" style="margin-top:14px">What we found</div>';
  if (fails.length || warns.length){
    html += '<ul class="ai-actions">';
    fails.slice(0, 5).forEach(function(f){ html += sevLi(f); });
    if (!fails.length) warns.slice(0, 5).forEach(function(f){ html += sevLi(f); });
    html += "</ul>";
  } else {
    html += '<p class="support">No critical or warning findings \u2014 keep TLS, headers and patching reviewed regularly.</p>';
  }
  var exploitable = fails.concat(warns).slice(0, 6);
  if (exploitable.length){
    html += '<div class="lbl" style="margin-top:14px">How hackers can exploit it</div><ul class="ai-actions">';
    exploitable.forEach(function(f){ html += "<li><b>" + esc(f.title) + "</b> \u2014 " + esc(exploitNarrative(f)) + "</li>"; });
    html += "</ul>";
  }
  var TRIED = [
    ["DNS", "Mapped DNS records (A/AAAA/MX/NS/TXT/CNAME) for the target."],
    ["WHOIS", "Looked up ownership/registrar and IP network/geo data."],
    ["IP info", "Identified the IP network and approximate origin."],
    ["Device", "Checked scan capabilities (root/tools/proxy state) and picked live techniques."],
    ["Ports", "Probed TCP ports and fingerprinted services and banners."],
    ["UDP ports", "Sent packet-level UDP probes (DNS/NTP/SNMP/SSDP\u2026)."],
    ["HTTP", "Audited HTTP behaviour: redirects, headers, cookies, fingerprint."],
    ["Fingerprint", "Fingerprinted the web stack and versions."],
    ["Cookies", "Checked cookie flags (Secure/HttpOnly/SameSite)."],
    ["TLS", "Audited TLS versions, ciphers and certificate chain."],
    ["Brute force", "Ran dictionary attacks: subdomains, paths and \u2014 where enabled \u2014 lab logins."],
    ["Active probes", "Fired live exploit probes: unauthenticated services and web injection/traversal checks."],
    ["Reverse engineering", "Fetched artifacts and triaged them statically (entropy, strings, permissions) \u2014 nothing executed."],
    ["Attack plan", "Built the strike plan from your imported report and aimed probes at its ports/findings first."],
    ["Attack import", "Parsed the imported vulnerability report into targeted strikes."],
    ["Anonymity", "Applied the configured proxy/Tor cover to the scan traffic."],
    ["LLM researcher", "Coordinated with a keyless LLM researcher endpoint for independent exploit analysis."],
    ["LLM attack chain", "Executed the researcher-planned CHAIN-PLAN steps with verified LabScope strikes (lead/auto mode)."]
  ];
  var sections = {};
  findings.forEach(function(f){ sections[f.section] = true; });
  var tried = [];
  TRIED.forEach(function(pair){ if (sections[pair[0]]) tried.push(pair[1]); });
  var aiFindings = findings.filter(function(f){ return f.section === "AI multi-attack"; });
  if (aiFindings.length){
    var conf = aiFindings.filter(function(f){ return /: confirmed$/.test(f.title); }).length;
    tried.push("Read every finding, built a multi-step strike plan and executed it (" + conf + " confirmed \u2014 exploitable now, the rest resisted or noted).");
  }
  if (tried.length){
    html += '<div class="lbl" style="margin-top:14px">What LabScope tried</div><ul class="ai-actions">';
    tried.forEach(function(t){ html += "<li>" + esc(t) + "</li>"; });
    html += "</ul>";
  }
  var next = [];
  var aiConfirmed = aiFindings.filter(function(f){ return f.sev === "FAIL" && /: confirmed$/.test(f.title); }).length;
  if (aiConfirmed) next.push("Re-scan after patching to verify every fix \u2014 import this report (Download \u2192 JSON) as the strike list.");
  if (fails.length) next.push("Hit the FAILs first (penetrable now), chain the WARNs next, then re-scan to confirm the kills.");
  if (findings.some(function(f){ return f.section === "Reverse engineering" && f.sev === "FAIL"; })) next.push("Quarantine flagged artifacts and send them for manual reverse engineering; rotate any exposed secrets first.");
  if (!settings.llmResearch && !ev.researcher) next.push("Enable the LLM researcher in Tools to coordinate a keyless public LLM for a second-opinion exploit analysis.");
  if (settings.proxyMode === "off") next.push("Re-run behind proxy/Tor (Settings \u2192 Anonymity) to test from a covered position.");
  if (next.length){
    html += '<div class="lbl" style="margin-top:14px">What LabScope can do next</div><ul class="ai-actions">';
    next.slice(0, 4).forEach(function(t){ html += "<li>" + esc(t) + "</li>"; });
    html += "</ul>";
  }
  if (ev.researcher){
    var llmModeLbl = { lead:"Lead attack chain", coordinate:"Coordinate with AI", scan:"Vuln scan only", auto:"Auto all" }[ev.researcherMode || ""] || "";
    html += '<div class="lbl" style="margin-top:14px">LLM researcher coordination' + (llmModeLbl ? " \u2014 " + llmModeLbl : "") + '</div>';
    html += '<p class="support">' + esc(ev.researcherEndpoint || "") + " \u00b7 " + ((ev.researcherMs || 0) / 1000).toFixed(1) + "s \u2014 independent analysis from the keyless endpoint (secrets redacted before sending).</p>";
    html += '<pre class="raw" style="max-height:340px;overflow:auto;white-space:pre-wrap">' + esc(ev.researcher) + "</pre>";
  }
  if (ev.hackerCracked){
    html += '<div class="lbl" style="margin-top:14px">Full hacker mode \u2014 cracked</div>';
    html += '<p class="support">' + esc(ev.hackerDetail || "surfaces cracked") + " \u2014 every credential and result found this run was replayed on all surfaces; these cracked first. Fix them before anything else.</p>";
  }
  return html + "</div>";
}

function renderDone(ev){
  if (ev.multi){ renderMulti(ev); return; }
  $("results").innerHTML = renderSingleHtml(ev);
  $("actions").style.display = "flex";
}
function renderMulti(ev){
  var h = '<div class="card"><h2>' + icon("radar", "ic sm") + " " + esc((ev.results || []).length) + " targets in scope</h2>";
  h += '<p class="desc">Combined run — open a target below for its full report.</p><ul class="ai-actions">';
  (ev.summary || []).forEach(function(line){ h += "<li>" + esc(line) + "</li>"; });
  h += "</ul></div>";
  (ev.results || []).forEach(function(r, i){
    var name = esc(r.target || ("target " + (i + 1)));
    var state = r.skipped ? " — skipped" : r.error ? " — failed" : "";
    h += '<details class="card"' + (i === 0 ? " open" : "") + '><summary style="cursor:pointer;font-weight:600">' + name + state + "</summary>";
    if (r.error) h += '<p class="desc">' + esc(r.error) + "</p>";
    else if (r.skipped) h += '<p class="desc">' + esc(r.reason || "skipped") + "</p>";
    else h += renderSingleHtml(r);
    h += "</details>";
  });
  $("results").innerHTML = h;
  $("actions").style.display = "flex";
}
function renderSingleHtml(ev){
  var html = "";
  var views = settings.resultView;
  if (views === "raw"){
    html += '<div class="card"><h3>Raw report</h3><pre class="raw">' + esc(ev.text || "") + "</pre></div>";
  } else {
    html += aiCard(ev);
    if (views === "both"){
      var order = [], by = {};
      (ev.findings || []).forEach(function(f){
        if (!by[f.section]){ by[f.section] = []; order.push(f.section); }
        by[f.section].push(f);
      });
      order.forEach(function(sec){
        html += '<div class="card"><h3>' + esc(sec) + "</h3>";
        by[sec].forEach(function(f){
          html += '<div class="finding"><span class="sevicon sev-' + esc(f.sev) + '">' + icon(SEV_ICON[f.sev] || "info") +
            '</span><div><span class="f-title">' + esc(f.title) + "</span>" +
            (f.detail ? '<div class="f-detail">' + esc(f.detail) + "</div>" : "") + "</div></div>";
        });
        html += "</div>";
      });
      if (!order.length) html += '<div class="card"><p class="desc">No findings.</p></div>';
    }
  }
  if (ev.counts){
    var chips = "";
    ["PASS","WARN","FAIL","INFO"].forEach(function(k){
      if (ev.counts[k]) chips += '<span class="count-chip sev-' + k + '">' + icon(SEV_ICON[k]) + " " + ev.counts[k] + " " + k.toLowerCase() + "</span>";
    });
    var legend = '<div class="sev-legend">' +
      '<span><span class="sevdot sev-FAIL"></span><b>FAIL</b> critical \u00b7 exploitable</span>' +
      '<span><span class="sevdot sev-WARN"></span><b>WARN</b> fix security settings</span>' +
      '<span><span class="sevdot sev-PASS"></span><b>PASS</b> safe</span>' +
      '<span><span class="sevdot sev-INFO"></span><b>INFO</b> observation</span>' +
      '<button type="button" class="chip-btn ripple guide-btn" data-guide="severity">' + icon("info", "ic sm") + ' Severity guide</button></div>';
    if (chips) html = '<div class="counts">' + chips + "</div>" + legend + html;
  }
  return html;
}
function download(name, content, type){
  var blob = new Blob([content], { type:type });
  var a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click();
  setTimeout(function(){ URL.revokeObjectURL(a.href); a.remove(); }, 500);
}
$("copyBtn").addEventListener("click", function(){
  if (!state.done) return;
  var text = state.done.text || "";
  if (navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(function(){ snack("Report copied to clipboard."); },
      function(){ snack("Copy failed — use Download."); });
  } else {
    var ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); snack("Report copied to clipboard."); }
    catch(e){ snack("Copy failed — use Download."); }
    ta.remove();
  }
});
$("mdBtn").addEventListener("click", function(){ if (state.done){ download("labscan-report.md", state.done.md || "", "text/markdown"); snack("Markdown report downloaded."); } });
$("jsonBtn").addEventListener("click", function(){ if (state.done){ download("labscan-report.json", state.done.json || "", "application/json"); snack("JSON report downloaded."); } });

/* ---------- settings bindings ---------- */
function setVal(id, val){ var el = $(id); if (el && document.activeElement !== el && el.value !== val) el.value = val; }
function applySettingsUI(){
  paintSeg("themeSeg", settings.theme);
  paintSeg("defaultEffortSeg", settings.defaultEffort);
  paintSeg("resultViewSeg", settings.resultView);
  paintSwitch($("setSubSwitch"), settings.subdomains);
  paintSwitch($("setPathsSwitch"), settings.paths);
  paintSwitch($("setLoginSwitch"), settings.labLoginEnabled);
  paintSwitch($("toolWhois"), settings.whoisGeo);
  paintSwitch($("toolTls"), settings.tlsAudit);
  paintSwitch($("toolDeep"), settings.deepHttp);
  paintSwitch($("toolExposure"), settings.exposureProbes);
  paintSwitch($("toolSmart"), settings.smartProbes);
  paintSwitch($("toolSubs"), settings.subdomains);
  paintSwitch($("toolPaths"), settings.paths);
  paintSwitch($("toolLogin"), settings.labLoginEnabled);
  paintSwitch($("toolActive"), settings.activeProbes);
  paintSwitch($("toolUdp"), settings.udpScan);
  paintSwitch($("toolReverse"), settings.reverseEngineering);
  paintSwitch($("toolAiAttack"), settings.aiAttack);
  paintHacker(settings.hackerMode);
  var cR = $("cooldownRange"); if (cR) cR.value = String(settings.scanCooldownSec);
  var cV = $("cooldownVal"); if (cV) cV.textContent = settings.scanCooldownSec + " s";
  paintSwitch($("toolLlm"), settings.llmResearch);
  paintSwitch($("toolTechFp"), settings.techFingerprint);
  paintSwitch($("toolCertIntel"), settings.certIntel);
  paintSwitch($("toolTlsDeep"), settings.tlsDeep);
  paintSwitch($("toolHeaderQ"), settings.headerQuality);
  paintSwitch($("toolEmailSec"), settings.emailSec);
  paintSwitch($("toolDnsSec"), settings.dnsSecurity);
  paintSwitch($("toolSvcExp"), settings.serviceExposure);
  paintSwitch($("toolDirList"), settings.dirListing);
  paintSwitch($("toolWellKnown"), settings.wellKnown);
  paintSwitch($("toolOpenRedir"), settings.openRedirect);
  paintSwitch($("toolHostInj"), settings.hostInjection);
  paintSwitch($("toolMixed"), settings.mixedContent);
  paintSwitch($("toolErrVerb"), settings.errorHandling);
  paintSwitch($("setAmoledSwitch"), settings.amoledBlack);
  paintSwitch($("setDensitySwitch"), settings.uiDensity === "compact");
  paintSwitch($("setMotionSwitch"), settings.reduceMotion);
  paintSwitch($("setHdrAutoSwitch"), settings.headerAutoCollapse !== false);
  paintSwitch($("setToolsOpenSwitch"), settings.toolsDefaultOpen);
  paintSwitch($("setAutoDlSwitch"), settings.autoDownloadReport);
  paintSeg("hackDefaultSeg", settings.defaultHackMode || "off");
  paintSwitch($("setNotifySwitch"), settings.notifyDone);
  paintSeg("textScaleSeg", settings.textScale || "normal");
  paintSeg("autoDlFormatSeg", settings.autoDownloadFormat || "md");
  var dR2 = $("delayRange"); if (dR2) dR2.value = String(settings.requestDelayMs || 0);
  var dV2 = $("delayVal"); if (dV2) dV2.textContent = (settings.requestDelayMs || 0) + " ms";
  var uaI2 = $("uaInput"); if (uaI2) uaI2.value = settings.userAgent || "";
  var ptI2 = $("portsInput"); if (ptI2) ptI2.value = settings.scanPorts || "";
  var scI2 = $("scopeInput"); if (scI2) scI2.value = settings.scanScope || "";
  updateToolsCount();
  applyLook();
  var tco = $("toolsCard");
  if (tco) {
    var wantOpen = !!settings.toolsDefaultOpen;
    tco.classList.toggle("open", wantOpen);
    var hh = tco.querySelector("h2"); if (hh) hh.setAttribute("aria-expanded", wantOpen ? "true" : "false");
  }
  if (state.hack === "off" && settings.defaultHackMode && settings.defaultHackMode !== "off") {
    state.hack = settings.defaultHackMode;
    paintSeg("hackModeSeg", state.hack);
    var stx = $("scanBtnTxt"); if (stx && !state.scanning) stx.textContent = "Run autonomous hack";
  }
  showTerms(false);
  paintSwitch($("setLlmSwitch"), settings.llmResearch);
  updateLlmModeUI();
  renderLlmPool();
  renderLlmPresets();
  paintSeg("proxyModeSeg", settings.proxyMode);
  setVal("setProxyUrl", settings.proxyUrl);
  setVal("setDohUrl", settings.dohUrl);
  var lmr = $("labLoginMaxRange"); if (lmr) lmr.value = settings.labLoginMaxAttempts;
  var lmv = $("labLoginMaxVal"); if (lmv) lmv.textContent = settings.labLoginMaxAttempts;
  setVal("setLoginUrl", settings.labLoginUrl);
  setVal("setLoginUserField", settings.labLoginUserField);
  setVal("setLoginPassField", settings.labLoginPassField);
  setVal("setLoginCreds", settings.labLoginCreds);
  paintSwitch($("setRememberSwitch"), settings.rememberTarget);
  var range = $("timeoutRange");
  range.value = settings.timeoutMs;
  $("timeoutVal").textContent = settings.timeoutMs + " ms";
  document.querySelectorAll(".swatch[data-seed]").forEach(function(b){
    b.classList.toggle("sel", b.getAttribute("data-seed").toUpperCase() === settings.seed.toUpperCase());
  });
  var cs = $("customSeed"); if (cs) cs.value = settings.seed;
  applyTheme();
  state.effort = settings.defaultEffort;
  paintEffortBar();
  updateEffortUI();
  if (settings.rememberTarget){
    var last = storeGet("labscan-last-target");
    if (last && !$("target").value){ $("target").value = last; $("clearBtn").style.display = ""; }
  }
}
bindSeg("themeSeg", function(v){ settings.theme = v; applyTheme(); saveSettings(); });
bindSeg("defaultEffortSeg", function(v){
  settings.defaultEffort = parseInt(v,10);
  state.effort = settings.defaultEffort; paintEffortBar(); updateEffortUI();
  saveSettings();
});
bindSeg("proxyModeSeg", function(v){ settings.proxyMode = v; saveSettings(); });
bindSeg("llmModeSeg", function(v){ settings.llmMode = v; updateLlmModeUI(); saveSettings(); });
$("setDohUrl").addEventListener("input", function(){ settings.dohUrl = this.value.trim(); saveSettings(); });
var LLM_PRESETS = [
  { id:"pollinations-get", label:"Pollinations GET", url:"https://text.pollinations.ai/{prompt}", model:"", keyless:true, hint:"No key \u00b7 ~1 req/45s" },
  { id:"pollinations-post", label:"Pollinations POST", url:"https://text.pollinations.ai/openai/chat/completions", model:"gpt-oss-20b", keyless:true, hint:"No key \u00b7 ~1 req/45s" },
  { id:"openrouter", label:"OpenRouter", url:"https://openrouter.ai/api/v1/chat/completions", model:"openrouter/free", keyless:false, hint:"Free key: openrouter.ai" },
  { id:"gemini", label:"Gemini", url:"https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", model:"gemini-3.8-flash", keyless:false, hint:"Free key: AI Studio (aistudio.google.com/apikey)" },
  { id:"groq", label:"Groq", url:"https://api.groq.com/openai/v1/chat/completions", model:"openai/gpt-oss-120b", keyless:false, hint:"Free key: console.groq.com" },
  { id:"openai", label:"OpenAI", url:"https://api.openai.com/v1/chat/completions", model:"gpt-4o-mini", keyless:false, hint:"Paid key: platform.openai.com" }
];
function maskKey(k){ if (!k) return "keyless"; return k.length <= 8 ? "\u2022\u2022\u2022\u2022" : "\u2022\u2022\u2022\u2022" + k.slice(-4); }
var LLM_MODE_DESC = {
  auto: "Auto all \u2014 LabScope picks per run: leads a full attack chain when exploitable findings exist; otherwise coordinates with the AI and vuln-scans.",
  lead: "Lead attack chain \u2014 the LLM plans the full chained attack (CHAIN-PLAN) and LabScope executes the matched strikes with verified primitives on authorised runs (Max/Attack); unmapped steps stay as plan notes.",
  coordinate: "Coordinate with AI \u2014 the LLM collaborates with LabScope's built-in AI analysis and strikes: exploit narrative, coverage check, follow-ups. Nothing extra is executed.",
  scan: "Vuln scan only \u2014 independent vulnerability review: missed vulnerabilities, false-positive suspects, severity corrections. No attack planning, no execution."
};
var LLM_MODE_SHORT = { auto:"Auto all", lead:"Lead attack chain", coordinate:"Coordinate with AI", scan:"Vuln scan only" };
function updateLlmModeUI(){
  paintSeg("llmModeSeg", settings.llmMode || "auto");
  var d = $("llmModeDesc"); if (d) d.textContent = LLM_MODE_DESC[settings.llmMode || "auto"] || LLM_MODE_DESC.auto;
  var t = $("toolLlmMode"); if (t) t.textContent = LLM_MODE_SHORT[settings.llmMode || "auto"] || "Auto all";
}
function renderLlmPool(){
  var host = $("llmPoolList"); if (!host) return;
  var pool = settings.llmEndpoints || [];
  if (!pool.length){
    host.innerHTML = '<p class="support" style="margin:4px 0 8px">No endpoints yet \u2014 the built-in Pollinations Classic (keyless) entry is used. Add a preset, paste your own free-tier key, or run Find keyless endpoints.</p>';
    return;
  }
  var html = "";
  pool.forEach(function(e2, i2){
    html += '<div class="row" style="align-items:flex-start"><span class="ric">' + icon("language") + '</span>' +
      '<div style="min-width:0"><div class="rtitle">' + esc(e2.label) + '</div>' +
      '<div class="rsub" style="word-break:break-all">' + esc(e2.url) + '</div>' +
      '<div class="rsub">' + esc(maskKey(e2.apiKey || "")) + (e2.model ? " \u00b7 " + esc(e2.model) : "") + "</div></div>" +
      '<span class="rsp" style="display:flex;align-items:center;gap:8px"><button type="button" class="switch' + (e2.enabled ? " on" : "") + '" role="switch" aria-checked="' + (e2.enabled ? "true" : "false") + '" aria-label="Enable ' + esc(e2.label) + '" onclick="togLlmEntry(' + i2 + ')"><span class="knob">' + icon("check", "ic on-ic") + icon("close", "ic off-ic") + '</span></button>' +
      '<button type="button" class="iconbtn" aria-label="Delete ' + esc(e2.label) + '" onclick="delLlmEntry(' + i2 + ')">' + icon("close") + "</button></span></div>";
  });
  host.innerHTML = html;
}
function togLlmEntry(i){
  settings.llmEndpoints = (settings.llmEndpoints || []).slice();
  if (!settings.llmEndpoints[i]) return;
  settings.llmEndpoints[i] = Object.assign({}, settings.llmEndpoints[i], { enabled: !settings.llmEndpoints[i].enabled });
  saveSettings(); renderLlmPool();
}
function delLlmEntry(i){
  settings.llmEndpoints = (settings.llmEndpoints || []).slice();
  settings.llmEndpoints.splice(i, 1);
  saveSettings(); renderLlmPool();
}
function renderLlmPresets(){
  var host = $("llmPresetRow"); if (!host) return;
  host.innerHTML = "";
  LLM_PRESETS.forEach(function(pr){
    var b = document.createElement("button");
    b.type = "button"; b.className = "chip-btn ripple"; b.textContent = pr.label; b.title = pr.hint;
    b.addEventListener("click", function(){
      var u = $("llmNewUrl"), m = $("llmNewModel"), l = $("llmNewLabel");
      if (u) u.value = pr.url;
      if (m) m.value = pr.model || "";
      if (l) l.value = pr.label;
      var st = $("llmProbeStatus"); if (st) st.textContent = pr.label + " \u2014 " + pr.hint + (pr.keyless ? " Just press Add endpoint (no key needed)." : " Paste your API key below, then press Add endpoint.");
    });
    host.appendChild(b);
  });
}
$("llmAddBtn").addEventListener("click", function(){
  var url = ($("llmNewUrl").value || "").trim();
  var st = $("llmProbeStatus");
  if (!/^https?:\\\/\\\//i.test(url)){ st.textContent = "Enter an http(s) endpoint URL first."; return; }
  settings.llmEndpoints = (settings.llmEndpoints || []).slice();
  if (settings.llmEndpoints.length >= 12){ st.textContent = "Pool is full (12 max). Delete an entry first."; return; }
  var hostName = "Endpoint";
  try { hostName = new URL(url).host; } catch (e2) {}
  settings.llmEndpoints.push({
    id: "e" + Date.now().toString(36),
    label: ($("llmNewLabel").value || "").trim().slice(0, 40) || hostName,
    url: url.slice(0, 400),
    apiKey: ($("llmNewKey").value || "").trim().slice(0, 220),
    model: ($("llmNewModel").value || "").trim().slice(0, 80),
    enabled: true
  });
  $("llmNewKey").value = ""; $("llmNewUrl").value = ""; $("llmNewLabel").value = ""; $("llmNewModel").value = "";
  saveSettings(); renderLlmPool();
  st.textContent = "Added \u2014 it joins the rotation after your existing endpoints.";
});
$("llmProbeBtn").addEventListener("click", function(){
  var st = $("llmProbeStatus");
  st.textContent = "Probing pool + keyless endpoints\u2026";
  fetch("/llm-probe", { method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ proxyMode: settings.proxyMode, proxyUrl: settings.proxyUrl, entries: settings.llmEndpoints || [] }) })
    .then(function(r){ return r.json(); })
    .then(function(j){
      var results = j.results || [];
      var live = results.filter(function(x){ return x.ok; });
      var added = 0;
      settings.llmEndpoints = (settings.llmEndpoints || []).slice();
      results.forEach(function(x){
        if (x.ok && x.source === "preset" && !settings.llmEndpoints.some(function(e2){ return e2.url === x.url; }) && settings.llmEndpoints.length < 12){
          settings.llmEndpoints.push({ id: "e" + Date.now().toString(36) + added, label: x.label, url: x.url, apiKey: "", model: "", enabled: true });
          added++;
        }
      });
      saveSettings(); renderLlmPool();
      if (live.length){
        st.textContent = "Live: " + live.map(function(x){ return x.label + " (" + x.ms + " ms)"; }).join(" \u00b7 ") + (added ? " \u2014 auto-added " + added + " keyless endpoint(s) to the pool." : ".");
      } else {
        st.textContent = "No endpoint answered just now (free lanes are rate-limited and best-effort). Add endpoints manually \u2014 rotation will find the live ones at scan time.";
      }
    })
    .catch(function(){ st.textContent = "Endpoint probe request failed."; });
});

$("labLoginMaxRange").addEventListener("input", function(){ settings.labLoginMaxAttempts = parseInt(this.value, 10); $("labLoginMaxVal").textContent = this.value; saveSettings(); });
$("proxyTestBtn").addEventListener("click", function(){
  var st = $("proxyTestStatus");
  st.textContent = "Testing\u2026";
  fetch("/proxy-test", { method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ mode: settings.proxyMode, url: settings.proxyUrl }) })
    .then(function(r){ return r.json(); })
    .then(function(j){ st.textContent = j.ok ? ("Proxy OK \u2014 " + j.detail) : ("Proxy failed \u2014 " + j.detail); })
    .catch(function(){ st.textContent = "Proxy test request failed."; });
});
$("setProxyUrl").addEventListener("input", function(){ settings.proxyUrl = this.value.trim(); saveSettings(); });
bindSeg("resultViewSeg", function(v){
  settings.resultView = v; saveSettings();
  if (state.done) renderDone(state.done);
});
$("timeoutRange").addEventListener("input", function(){
  settings.timeoutMs = parseInt(this.value,10);
  $("timeoutVal").textContent = settings.timeoutMs + " ms";
  saveSettings();
});
bindSwitch("setSubSwitch", function(on){ settings.subdomains = on; paintSwitch($("toolSubs"), on); saveSettings(); });
bindSwitch("setLlmSwitch", function(on){ settings.llmResearch = on; paintSwitch($("toolLlm"), on); saveSettings(); });
bindSwitch("setPathsSwitch", function(on){ settings.paths = on; paintSwitch($("toolPaths"), on); saveSettings(); });
bindSwitch("setLoginSwitch", function(on){ settings.labLoginEnabled = on; paintSwitch($("toolLogin"), on); saveSettings(); });
$("setLoginUrl").addEventListener("input", function(){ settings.labLoginUrl = this.value.trim(); saveSettings(); });
$("setLoginUserField").addEventListener("input", function(){ var v = this.value.trim(); if (v) settings.labLoginUserField = v; saveSettings(); });
$("setLoginPassField").addEventListener("input", function(){ var v = this.value.trim(); if (v) settings.labLoginPassField = v; saveSettings(); });
$("setLoginCreds").addEventListener("input", function(){ settings.labLoginCreds = this.value; saveSettings(); });
function bindTool(id, key, peerId){
  bindSwitch(id, function(on){ settings[key] = on; if (peerId) paintSwitch($(peerId), on); saveSettings(); });
}
bindTool("toolWhois", "whoisGeo");
bindTool("toolTls", "tlsAudit");
bindTool("toolDeep", "deepHttp");
bindTool("toolExposure", "exposureProbes");
bindTool("toolSmart", "smartProbes");
bindTool("toolSubs", "subdomains", "setSubSwitch");
bindTool("toolPaths", "paths", "setPathsSwitch");
bindTool("toolLogin", "labLoginEnabled", "setLoginSwitch");
bindTool("toolActive", "activeProbes");
bindTool("toolUdp", "udpScan");
function paintHacker(on){ paintSwitch($("toolHacker"), on); paintSwitch($("setHackerSwitch"), on); var t2 = $("toolHackerSub"); if (t2) t2.textContent = on ? "On" : "Off"; }
bindSwitch("toolHacker", function(on){ settings.hackerMode = on; paintHacker(on); saveSettings(); });
bindSwitch("setHackerSwitch", function(on){ settings.hackerMode = on; paintHacker(on); saveSettings(); });
$("cooldownRange").addEventListener("input", function(){ settings.scanCooldownSec = parseInt(this.value, 10); $("cooldownVal").textContent = this.value + " s"; saveSettings(); });
function loadHistoryUI(){
  return fetch("/history").then(function(r){ return r.json(); }).then(function(j){
    var list = j.entries || []; var el = $("historyList"); if (!el) return;
    if (!list.length){ el.textContent = "No scans recorded yet."; return; }
    el.innerHTML = "";
    list.slice(0, 8).forEach(function(e){
      var row = document.createElement("div");
      var when = String(e.date || "").slice(0, 16).replace("T", " ");
      var counts = e.counts || {};
      row.innerHTML = '<div style="width:100%"><div class="rtitle">' + esc(e.target || e.targetKey || "?") + (e.cracked ? " \u2014 cracked" : "") + '</div><div class="rsub">' + when + " \u00b7 " + esc(e.mode || "") + " \u00b7 effort " + esc(String(e.effort || "")) + " \u00b7 " + (counts.FAIL || 0) + " FAIL / " + (counts.WARN || 0) + " WARN" + (e.crackedDetail ? " \u00b7 " + esc(e.crackedDetail) : "") + (e.hackerMode ? " \u00b7 hacker mode" : "") + '</div></div>';
      el.appendChild(row);
    });
  }).catch(function(){ var el = $("historyList"); if (el) el.textContent = "Scan memory unavailable."; });
}
$("historyRefreshBtn").addEventListener("click", function(){ loadHistoryUI(); });
$("historyClearBtn").addEventListener("click", function(){ fetch("/history/clear", { method:"POST" }).then(function(){ return loadHistoryUI(); }).then(function(){ snack("Scan memory cleared"); }).catch(function(){ snack("Failed to clear scan memory"); }); });
loadHistoryUI();
bindTool("toolReverse", "reverseEngineering");
bindTool("toolAiAttack", "aiAttack");
bindTool("toolLlm", "llmResearch", "setLlmSwitch");
bindTool("toolTechFp", "techFingerprint");
bindTool("toolCertIntel", "certIntel");
bindTool("toolTlsDeep", "tlsDeep");
bindTool("toolHeaderQ", "headerQuality");
bindTool("toolEmailSec", "emailSec");
bindTool("toolDnsSec", "dnsSecurity");
bindTool("toolSvcExp", "serviceExposure");
bindTool("toolDirList", "dirListing");
bindTool("toolWellKnown", "wellKnown");
bindTool("toolOpenRedir", "openRedirect");
bindTool("toolHostInj", "hostInjection");
bindTool("toolMixed", "mixedContent");
bindTool("toolErrVerb", "errorHandling");
bindSwitch("setAmoledSwitch", function(on){ settings.amoledBlack = on; applyLook(); saveSettings(); });
bindSwitch("setDensitySwitch", function(on){ settings.uiDensity = on ? "compact" : "comfortable"; applyLook(); saveSettings(); });
bindSwitch("setMotionSwitch", function(on){ settings.reduceMotion = on; applyLook(); saveSettings(); });
bindSwitch("setHdrAutoSwitch", function(on){ settings.headerAutoCollapse = on; saveSettings(); });
bindSwitch("setToolsOpenSwitch", function(on){ settings.toolsDefaultOpen = on; saveSettings(); });
bindSwitch("setAutoDlSwitch", function(on){ settings.autoDownloadReport = on; saveSettings(); });
bindSeg("hackDefaultSeg", function(v){ settings.defaultHackMode = v || "off"; saveSettings(); });
bindSwitch("setNotifySwitch", function(on){ settings.notifyDone = on; saveSettings(); });
bindSeg("textScaleSeg", function(v){ settings.textScale = v || "normal"; applyLook(); saveSettings(); });
bindSeg("autoDlFormatSeg", function(v){ settings.autoDownloadFormat = v || "md"; saveSettings(); });
$("delayRange").addEventListener("input", function(){ settings.requestDelayMs = parseInt(this.value, 10) || 0; $("delayVal").textContent = settings.requestDelayMs + " ms"; saveSettings(); });
$("uaInput").addEventListener("change", function(){ settings.userAgent = this.value.trim().slice(0,200); saveSettings(); snack("User-Agent saved."); });
$("portsInput").addEventListener("change", function(){ settings.scanPorts = this.value.trim().slice(0,300); saveSettings(); snack("Scan ports saved."); });
$("scopeInput").addEventListener("change", function(){ settings.scanScope = this.value.trim().slice(0,500); saveSettings(); snack("Scope allowlist saved."); });
$("clearAppDataBtn").addEventListener("click", function(){
  try { localStorage.clear(); } catch (e) {}
  try { fetch("/history/clear", { method:"POST" }); } catch (e) {}
  snack("App data cleared — resetting and reloading…");
  setTimeout(function(){ $("resetBtn").click(); setTimeout(function(){ location.reload(); }, 500); }, 200);
});
function applyLook(){
  document.documentElement.classList.toggle("amoled", !!settings.amoledBlack);
  document.body.classList.toggle("density-compact", settings.uiDensity === "compact");
  document.body.classList.toggle("reduce-motion", !!settings.reduceMotion);
  document.body.classList.toggle("text-small", settings.textScale === "small");
  document.body.classList.toggle("text-large", settings.textScale === "large");
}
function showTerms(recheck){
  var dlg = $("termsDialog"); if (!dlg) return;
  var agreed = false;
  try { agreed = localStorage.getItem("labscope.terms") === "1"; } catch (e) {}
  if (!agreed) agreed = !!settings.termsAgreed;
  if (agreed && !recheck) { dlg.hidden = true; return; }
  dlg.hidden = false;
}
$("viewTermsBtn").addEventListener("click", function(){ showTerms(true); });
$("termsAgreeBtn").addEventListener("click", function(){
  settings.termsAgreed = true; saveSettings();
  try { localStorage.setItem("labscope.terms", "1"); } catch (e) {}
  $("termsDialog").hidden = true;
  snack("Terms accepted \u2014 use LabScope only on systems you own or are authorised to test.");
});
/* ---------- mode (Auto / Attack) + report import ---------- */
var attackImport = null;
function normSevClient(s){ var u = String(s || "INFO").toUpperCase(); return u === "WARNING" ? "WARN" : u; }
function parseAttackReport(text){
  var findings = []; var target = "";
  var trimmed = String(text || "").trim();
  if (trimmed.charAt(0) === "{" || trimmed.charAt(0) === "[") {
    try {
      var j = JSON.parse(trimmed);
      if (Array.isArray(j)) j = { findings: j };
      else if (j && !j.findings && j.report && j.report.findings) j = j.report;
      if (j) {
        target = String(j.target || (j.meta && j.meta.target) || "");
        (j.findings || []).forEach(function(f){
          findings.push({ severity: normSevClient(f.severity || f.sev || f.level || "INFO"), section: String(f.section || f.category || ""), title: String(f.title || f.name || f.message || ""), detail: String(f.detail || f.description || "") });
        });
      }
    } catch(e) { /* fall through to text parsing */ }
  }
  if (!findings.length) {
    var section = "";
    String(text || "").split("\\n").forEach(function(raw){
      var line = raw.trim(); if (!line) return;
      var h = line.match(/^#{1,3}\\s+(.*)$/); if (h) { section = h[1].trim(); return; }
      var tm = line.match(/^- \\*\\*target\\*\\*:\\s*(.+)$/i); if (tm) { target = tm[1].trim(); return; }
      if (line.charAt(0) === "|") {
        var parts = line.split("|").map(function(x){ return x.trim(); }).filter(function(x){ return x.length; });
        if (parts.length >= 2 && /^(CRITICAL|FAIL|WARN|WARNING|HIGH|MEDIUM|INFO|PASS)$/i.test(parts[0])) {
          findings.push({ severity: normSevClient(parts[0]), section: parts[1] || section, title: parts[2] || parts[1] || "", detail: parts[3] || "" });
          return;
        }
      }
      var m = line.match(/\\*\\*\\[(CRITICAL|FAIL|WARN|WARNING|HIGH|MEDIUM|INFO|PASS)\\]\\*\\*\\s*(.{2,220})/i)
        || line.match(/^\\[(CRITICAL|FAIL|WARN|WARNING|HIGH|MEDIUM|INFO|PASS)\\]\\s*(.{2,220})$/i)
        || line.match(/\\b(CRITICAL|FAIL|WARN|WARNING|HIGH|MEDIUM|INFO)\\b\\s*[-—:)]\\s*(.{2,220})$/i);
      if (m) {
        var rest = m[2].trim();
        var dash = rest.indexOf(" — ");
        findings.push({ severity: normSevClient(m[1]), section: section, title: (dash >= 0 ? rest.slice(0, dash) : rest).trim(), detail: (dash >= 0 ? rest.slice(dash + 3) : line.slice(0, 240)).trim() });
      }
    });
  }
  if (!target) { var um = String(text || "").match(/https?:\\/\\/[^\\s"')\\]]+/); if (um) target = um[0]; }
  return { target: target, findings: findings.filter(function(f){ return f.title; }).slice(0, 200) };
}
$("attackFile").addEventListener("change", function(){
  var file = this.files && this.files[0];
  if (!file) return;
  var reader = new FileReader();
  reader.onload = function(){
    var parsed = parseAttackReport(String(reader.result || ""));
    attackImport = { name: file.name, target: parsed.target, findings: parsed.findings };
    if (parsed.target && !$("target").value) { $("target").value = parsed.target; $("clearBtn").style.display = ""; }
    var fails = parsed.findings.filter(function(f){ return f.severity === "FAIL" || f.severity === "CRITICAL"; }).length;
    $("attackStatus").textContent = "Imported " + file.name + " — " + parsed.findings.length + " findings, " + fails + " fail. Targeted first.";
    $("attackClearBtn").hidden = false;
    snack("Report imported: " + parsed.findings.length + " findings.");
  };
  reader.onerror = function(){ snack("Could not read that file."); };
  reader.readAsText(file);
  this.value = "";
});
$("attackClearBtn").addEventListener("click", function(){
  attackImport = null;
  $("attackStatus").textContent = "No report imported.";
  this.hidden = true;
});

var GUIDES = {
  whois: { title: "WHOIS + IP info", body: '<ul class="ai-actions"><li>Looks up domain ownership/registrar records and the target IP network and approximate location.</li><li>Runs in every scan unless toggled off. Public data only.</li></ul>' },
  tls: { title: "TLS certificate audit", body: '<ul class="ai-actions"><li>Checks protocol version, cipher, expiry, hostname match and certificate chain on HTTPS targets.</li><li>Answers: is the connection modern and trustworthy?</li></ul>' },
  deep: { title: "Deep HTTP fingerprint", body: '<ul class="ai-actions"><li>Probes HTTP methods (OPTIONS/TRACE) and fingerprints the stack: server headers, generator tags, framework traces.</li><li>Medium effort and up. The Smart operator reads these findings to plan follow-ups.</li></ul>' },
  exposure: { title: "Exposure probes", body: '<ul class="ai-actions"><li>Fetches sensitive files (.env, .git/HEAD, keys, SQL backups, configs) and only flags them when the content proves exposure.</li><li>Medium effort and up. A bare 200 is not enough to be flagged.</li></ul>' },
  smart: { title: "Smart follow-up probes", body: '<ul class="ai-actions"><li>Content-verified checks triggered by what fingerprinting found: WordPress REST/XML-RPC, OpenAPI docs, Spring Actuator, GraphQL, security.txt.</li><li>Medium effort and up; the Smart operator can force the WordPress chain even at Lite.</li></ul>' },
  subs: { title: "Subdomain brute force", body: '<ul class="ai-actions"><li>Resolves a 264-word dictionary against the domain, detects wildcard DNS, then probes each find on the web.</li><li>Max effort only, under the one-time authorised confirmation.</li></ul>' },
  paths: { title: "Path discovery", body: '<ul class="ai-actions"><li>Probes up to 367 sensitive paths (admin panels, backups, debug endpoints, config files), suppresses soft-404s, then content-verifies hits.</li><li>Max effort only, under the one-time authorised confirmation.</li></ul>' },
  login: { title: "Lab login test", body: '<ul class="ai-actions"><li>Auto-discovers the login form (real field names + POST target), then tries known lab/default credentials from Settings.</li><li>Max effort only. Credentials live only in this device config file; bounded and throttled.</li></ul>' },
  udp: { title: "UDP packet scan", body: '<ul class="ai-actions"><li>Packet-level UDP probes (DNS, NTP, SNMP, SSDP, IKE, mDNS...) — open vs filtered read from replies and ICMP feedback. Works without root.</li><li>Effort 1.5 and up. On rooted/privileged devices extra external packet tools (nmap SYN) join in at Max.</li></ul>' },
  active: { title: "Active attack probes", body: '<ul class="ai-actions"><li>Opt-in offensive checks: FTP anonymous login, SMTP open relay, unauthenticated Redis/Elasticsearch/Memcached/Docker-API, SNMP public community, SQL-error, reflection, open-redirect, path-traversal, SSTI and CRLF probes, DNS zone transfer — intensities scale with the effort bar.</li><li>Max effort and authorised confirmation required. Off by default.</li></ul>' },
  reverse: { title: "Reverse engineering", body: '<ul class="ai-actions"><li>At Max, when path discovery finds a downloadable artifact (.apk/.dex/.jar/.ipa), LabScope fetches it (through the proxy, if on) and triages it without executing: format, SHA-256, entropy, archive entries, and strings — embedded URLs/IPs, hardcoded-secret patterns, risky capability APIs.</li><li>For APKs it also reads manifest permissions. Secret indicators or high-risk capabilities produce a decisive FAIL verdict: manual reverse engineering recommended. Standalone on any file: labscan --analyze file.apk</li></ul>' },
  aiattack: { title: "AI multi-planned attacking", body: '<ul class="ai-actions"><li><b>Last stage:</b> after recon, vulnerability tests, brute force and RE have collected every finding, the AI reads all FAIL/WARN results and builds one prioritised multistep attack plan.</li><li>It then executes the plan with the LabScope tools: unauthenticated service strikes (Redis, Elasticsearch, FTP, SMTP, Memcached, Docker API), sensitive-file disclosure grabs (.env, .git, SQL dumps), active web payloads (SQLi, XSS, LFI, SSRF probes), a credential chain (secrets leaked in files are fed into the login strike), TLS verification and dangling-DNS checks.</li><li>Confirmed strikes become FAIL findings \u2014 that weakness is exploitable right now. Resisted strikes stay INFO evidence the target held this run.</li><li>Runs at Max effort behind the authorised confirmation. The number of strikes scales with the effort bar.</li></ul>' },
  hacker: { title: "Full hacker mode", body: '<ul class="ai-actions"><li><b>All-out last stage, time-boxed under a minute.</b> Takes everything the scan found &mdash; cracked logins, credentials harvested from exposed files, captured tokens, open ports, subdomains &mdash; and replays it everywhere: web logins on the target and every subdomain, FTP/Redis/SMTP AUTH, HTTP Basic and Bearer tokens against auth walls.</li><li>Then sweeps every service for unauthenticated access (Redis, Elasticsearch, FTP anonymous, SMTP relay, Memcached, Docker API, SNMP, zone transfer) and fires the full web payload set (SQLi, XSS, LFI, SSRF, redirect).</li><li>Successful replays are FAIL findings &mdash; that surface is cracked &mdash; and the outcome is saved to scan memory so the target stays marked as cracked.</li><li>Authorised scans only (the confirm switch on the Scan screen). Use it only on labs and CTFs you own or have permission to test.</li><li>Every phase checks the clock and sizes its try-lists to the budget, so the sweep lands under a minute; the same-target cooldown keeps it from being re-run pointlessly.</li></ul>' },
  severity: { title: "What FAIL / WARN / PASS mean", body: '<ul class="ai-actions"><li><b style="color:var(--error)">FAIL \u2014 critical, exploitable.</b> A confirmed weakness an attacker can use right now: open database, working default credentials, readable secrets. Fix these first.</li><li><b style="color:var(--warn)">WARN \u2014 must change security settings.</b> Not directly exploitable on its own, but a real misconfiguration. Attackers chain WARNs together (weak TLS + missing headers + version leak) into a breach \u2014 harden them, do not ignore them.</li><li><b style="color:var(--pass)">PASS (green) \u2014 safe.</b> That check passed. No action needed.</li><li><b>INFO \u2014 observation.</b> Context only: ports seen, banners, timings. No action by itself.</li><li>Rule of thumb: <b>FAIL = fix today \u00b7 WARN = fix this week \u00b7 PASS = leave it \u00b7 INFO = know it.</b></li></ul>' },
  llm: { title: "LLM researcher coordination", body: '<ul class="ai-actions"><li><b>LLM modes:</b> <b>Auto all</b> resolves per run \u2014 it leads the full attack chain when exploitable FAILs are present, otherwise coordinates + vuln-scans. <b>Lead attack chain</b>: the LLM returns a numbered CHAIN-PLAN and LabScope executes the matched steps with its verified strike primitives (authorised Max runs only; unmapped steps become manual notes \u2014 the LLM never runs free-form commands). <b>Coordinate with AI</b>: collaborates with the built-in AI strikes \u2014 exploit narrative, coverage judgement, follow-up ideas; nothing extra executes. <b>Vuln scan only</b>: missed vulnerabilities, false positives, severity corrections \u2014 no attack planning.</li><li><b>Endpoint pool + rotation:</b> Settings \u2192 AI researcher holds up to 12 endpoints (URL, optional API key, optional model). Each run starts at a rotating position; if an endpoint fails or is rate-limited, LabScope silently tries the next \u2014 a warning appears only if every endpoint fails.</li><li><b>Keyless lanes shipped:</b> Pollinations Classic GET and its OpenAI-compatible POST lane need no key (brief rate limits). <b>Find keyless endpoints</b> probes them from this device and auto-adds the live ones.</li><li><b>Bring your own free keys:</b> presets for OpenRouter (openrouter/free), Gemini AI Studio (gemini-3.8-flash), Groq and OpenAI prefill the form \u2014 paste your key and press Add. Keys live only in this device config file.</li><li><b>Coordination:</b> the prompt carries the findings plus what the AI strikes confirmed/resisted; replies land in the LLM researcher findings and the Smart AI card.</li><li><b>Privacy:</b> credential values/cloud keys are redacted from findings before sending; requests honour proxy mode.</li></ul>' }
};
function openGuide(key){
  var g = GUIDES[key]; if (!g) return;
  $("guideTitle").textContent = g.title;
  $("guideBody").innerHTML = g.body;
  $("guideDialog").hidden = false;
}
function closeGuide(){ $("guideDialog").hidden = true; }
document.querySelectorAll(".guide-btn").forEach(function(b){
  b.addEventListener("click", function(){ openGuide(b.getAttribute("data-guide")); });
});
document.addEventListener("click", function(e){
  var b = e.target.closest ? e.target.closest(".guide-btn[data-guide]") : null;
  if (b) openGuide(b.getAttribute("data-guide"));
});
$("guideCloseBtn").addEventListener("click", closeGuide);
$("guideDialog").addEventListener("click", function(e){ if (e.target === this) closeGuide(); });
bindSwitch("setRememberSwitch", function(on){
  settings.rememberTarget = on; saveSettings();
  if (!on) storeSet("labscan-last-target", null);
});
document.querySelectorAll(".swatch[data-seed]").forEach(function(b){
  b.addEventListener("click", function(){
    settings.seed = b.getAttribute("data-seed").toUpperCase();
    applyTheme(); applySettingsUI(); saveSettings();
  });
});
$("customSeed").addEventListener("input", function(){
  settings.seed = this.value.toUpperCase(); applyTheme();
  document.querySelectorAll(".swatch[data-seed]").forEach(function(b){ b.classList.remove("sel"); });
});
$("customSeed").addEventListener("change", function(){ saveSettings(); });
$("exportBtn").addEventListener("click", function(){
  download("labscan-settings.json", JSON.stringify(settings, null, 2) + "\\n", "application/json");
  snack("Settings exported as labscan-settings.json.");
});
$("importFile").addEventListener("change", function(){
  var f = this.files && this.files[0]; this.value = "";
  if (!f) return;
  var reader = new FileReader();
  reader.onload = function(){
    try {
      var parsed = JSON.parse(String(reader.result || "{}"));
      settings = sanitize(parsed.config || parsed, settings);
      applySettingsUI(); saveSettings();
      snack("Settings imported and saved.");
    } catch(e){ snack("Import failed — not a valid settings JSON file."); }
  };
  reader.readAsText(f);
});
$("resetBtn").addEventListener("click", function(){
  settings = sanitize({}, DEFAULTS);
  applySettingsUI(); saveSettings();
  snack("Settings reset to defaults.");
});

/* ---------- views, app bar, ripple ---------- */
function setView(name){
  var scan = name === "scan", apk = name === "apk";
  $("view-scan").style.display = scan ? "" : "none";
  $("view-apk").style.display = apk ? "" : "none";
  $("view-settings").style.display = (scan || apk) ? "none" : "";
  document.querySelectorAll(".navinner button").forEach(function(b){
    b.classList.toggle("sel", b.getAttribute("data-nav") === name);
  });
  document.querySelectorAll("#viewSwitch .slide-btn").forEach(function(b){
    var on = b.getAttribute("data-view") === name;
    b.classList.toggle("sel", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  var sw = $("viewSwitch");
  if (sw) { sw.classList.toggle("apk", apk); sw.style.display = (scan || apk) ? "" : "none"; }
  $("pageTitle").textContent = scan ? "Scan a target" : apk ? "APK Builder" : "Settings";
  $("pageSub").textContent = scan
    ? "Paste a website URL, domain or IP. Only scan systems you own or have permission to test."
    : apk
    ? "Build web2apk / zip2apk artifacts and inject inert lab payloads — authorised lab use only."
    : "Appearance, scan defaults and the config file — saved on this device.";
  window.scrollTo(0, 0);
}
document.querySelectorAll("#viewSwitch .slide-btn").forEach(function(b){
  b.addEventListener("click", function(){ setView(b.getAttribute("data-view")); });
});
bindSeg("hackModeSeg", function(v){
  state.hack = v || "off";
  if (!state.scanning) $("scanBtnTxt").textContent = state.hack !== "off" ? "Run autonomous hack" : "Scan target";
});
paintSeg("hackModeSeg", "off");

/* header collapse — branding + titles + switch fold into one slim row (choice is remembered) */
var hdrBar = $("appbar"), hdrBtn = $("hdrToggle");
function setHdrCompact(compact){
  hdrBar.classList.toggle("collapsed", !!compact);
  hdrBtn.classList.toggle("flipped", !compact);
  hdrBtn.setAttribute("aria-expanded", compact ? "false" : "true");
  hdrBtn.setAttribute("aria-label", compact ? "Expand header" : "Collapse header");
  try { localStorage.setItem("labscope.hdrCompact", compact ? "1" : "0"); } catch (e) {}
}
hdrBtn.addEventListener("click", function(){ setHdrCompact(!hdrBar.classList.contains("collapsed")); });
try { if (localStorage.getItem("labscope.hdrCompact") === "1") setHdrCompact(true); } catch (e) {}

/* tools card — live enabled count shown in its compact header row */
function updateToolsCount(){
  var el = $("toolsCount"); if (!el) return;
  var all = document.querySelectorAll("#toolsCard .toolgrid .switch").length;
  var on = document.querySelectorAll("#toolsCard .toolgrid .switch.on").length;
  el.textContent = on + "/" + all + " on";
}
var toolsCardEl = $("toolsCard");
if (toolsCardEl) toolsCardEl.addEventListener("click", function(){ setTimeout(updateToolsCount, 0); });
updateToolsCount();

/* ---------- APK Builder (client) ---------- */
var apkSourceKind = "url";
bindSeg("apkSourceSeg", function(v){
  apkSourceKind = v;
  $("apkUrlBox").style.display = v === "url" ? "" : "none";
  $("apkFileBox").style.display = v === "file" ? "" : "none";
  $("apkHtmlBox").style.display = v === "html" ? "" : "none";
});
paintSeg("apkSourceSeg", "url");
$("apkFile").addEventListener("change", function(){
  var f = $("apkFile").files[0];
  $("apkFileStatus").textContent = f ? (f.name + " (" + Math.round(f.size / 1024) + " KB)") : "No file chosen.";
});
fetch("/payloads").then(function(r){ return r.json(); }).then(function(j){
  var box = $("apkPayloads"); if (!box) return;
  (j.payloads || []).forEach(function(p){
    var b = document.createElement("button");
    b.type = "button";
    b.className = "chip-btn ripple";
    b.setAttribute("data-pid", p.id);
    b.style.opacity = "0.72";
    b.textContent = p.label;
    b.title = p.simulates || "";
    b.addEventListener("click", function(){
      b.classList.toggle("sel");
      b.style.opacity = b.classList.contains("sel") ? "1" : "0.72";
    });
    box.appendChild(b);
  });
}).catch(function(){});
function apkSelectedPayloads(){
  return [].slice.call(document.querySelectorAll("#apkPayloads .chip-btn.sel")).map(function(b){ return b.getAttribute("data-pid"); });
}
function sendApkBuild(body){
  $("apkBuildTxt").textContent = "Building…";
  $("apkBuildBtn").disabled = true;
  fetch("/apkbuild", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })
    .then(function(r){ return r.json(); })
    .then(function(j){ renderApkResult(j); })
    .catch(function(){ snack("Build request failed."); })
    .then(function(){ $("apkBuildTxt").textContent = "Build"; $("apkBuildBtn").disabled = false; });
}
$("apkBuildBtn").addEventListener("click", function(){
  var body = { kind: apkSourceKind, payloadIds: apkSelectedPayloads(), appName: $("apkName").value, packageId: $("apkPkg").value };
  if (apkSourceKind === "url"){
    body.url = $("apkUrl").value;
    if (!body.url){ snack("Enter a website URL first."); return; }
    sendApkBuild(body);
  } else if (apkSourceKind === "html"){
    body.html = $("apkHtml").value;
    if (!body.html){ snack("Paste an HTML page first."); return; }
    sendApkBuild(body);
  } else {
    var f = $("apkFile").files[0];
    if (!f){ snack("Choose a file first."); return; }
    var rd = new FileReader();
    rd.onload = function(){
      body.fileName = f.name;
      body.fileB64 = String(rd.result).split(",")[1];
      sendApkBuild(body);
    };
    rd.readAsDataURL(f);
  }
});
function renderApkResult(j){
  var box = $("apkResult");
  if (!box) return;
  if (!j || j.ok === false){
    box.innerHTML = '<div class="card"><h2>Build failed</h2><p class="desc">' + esc((j && j.error) || "unknown error") + "</p></div>";
    snack("Build failed.");
    return;
  }
  var r = j.result || {};
  var h = '<div class="card"><h2>' + icon("check_circle", "ic sm") + " Build result</h2>";
  if (j.mode === "inject"){
    h += '<p class="desc">Injected ' + (r.injected || []).length + " payload(s) — RE triage " + (r.triage && r.triage.highInterest ? "FLAGGED the artifact" : "did not flag the artifact") + ".</p>";
    h += '<ul class="ai-actions"><li><b>Detected markers:</b> ' + esc(((r.triage && r.triage.detected) || []).join(", ") || "—") + "</li>";
    h += "<li><b>Missed:</b> " + esc(((r.triage && r.triage.missed) || []).join(", ") || "none") + "</li></ul>";
  } else {
    h += '<p class="desc"><b>' + esc(r.appName || "app") + "</b> · " + esc(r.packageId || "") + " — " + (r.apkBuilt ? "real APK built" : "complete Gradle project (no APK toolchain here)") + "</p>";
    if (r.apkNote) h += '<div class="cfg-status">' + esc(r.apkNote) + "</div>";
    if (r.decisions && r.decisions.length){
      h += '<div class="lbl" style="margin-top:12px">Smart decisions</div><ul class="ai-actions">';
      r.decisions.forEach(function(d){ h += "<li><b>" + esc(d.decision) + "</b> — " + esc(d.reason) + "</li>"; });
      h += "</ul>";
    }
    if (r.healing && r.healing.length){
      h += '<div class="lbl" style="margin-top:12px">Auto healing</div><ul class="ai-actions">';
      r.healing.forEach(function(a){ h += "<li>" + esc(a.action || a.what || a.step || "heal") + (a.detail || a.reason ? " — " + esc(a.detail || a.reason) : "") + "</li>"; });
      h += "</ul>";
    }
    if (r.selfTest){
      h += '<div class="lbl" style="margin-top:12px">RE self-test</div><ul class="ai-actions"><li><b>' + (r.selfTest.detected ? "PASSED" : "PARTIAL") + "</b> — " + esc(r.selfTest.detail || "") + "</li></ul>";
    }
    if (r.toolchain){
      var t = r.toolchain;
      var have = Object.keys(t).filter(function(k){ return t[k]; });
      h += '<div class="lbl" style="margin-top:12px">Toolchain</div><div class="cfg-status">' + (have.length ? esc(have.join(", ")) + " available on this host" : "none available — project output only") + "</div>";
    }
  }
  if (j.files && j.files.length){
    h += '<div class="lbl" style="margin-top:12px">Artifacts</div><div style="display:flex;gap:8px;flex-wrap:wrap">';
    j.files.forEach(function(f){
      h += '<a class="chip-btn ripple" style="text-decoration:none" href="/download?build=' + encodeURIComponent(j.dir || "") + "&file=" + encodeURIComponent(f) + '">' + icon("download", "ic sm") + " " + esc(f) + "</a>";
    });
    h += "</div>";
  }
  h += "</div>";
  box.innerHTML = h;
  snack("Build finished.");
}
document.querySelectorAll(".navinner button").forEach(function(b){
  b.addEventListener("click", function(){ setView(b.getAttribute("data-nav")); });
});
var barCompact = false, barTicking = false;
window.addEventListener("scroll", function(){
  if (barTicking) return;
  barTicking = true;
  requestAnimationFrame(function(){
    barTicking = false;
    var y = window.scrollY || 0;
    if (settings.headerAutoCollapse === false) {
      if (barCompact) { barCompact = false; $("appbar").classList.remove("compact"); }
    } else {
      if (!barCompact && y > 140) { barCompact = true; $("appbar").classList.add("compact"); }
      else if (barCompact && y < 40) { barCompact = false; $("appbar").classList.remove("compact"); }
    }
  });
}, { passive:true });
document.addEventListener("pointerdown", function(e){
  var el = e.target.closest ? e.target.closest(".ripple") : null;
  if (!el) return;
  var r = el.getBoundingClientRect(), d = Math.max(r.width, r.height) * 2.2;
  var span = document.createElement("span");
  span.className = "rr";
  span.style.width = span.style.height = d + "px";
  span.style.left = (e.clientX - r.left - d/2) + "px";
  span.style.top = (e.clientY - r.top - d/2) + "px";
  el.appendChild(span);
  setTimeout(function(){ span.remove(); }, 600);
});

/* init */
/* Settings cards start unopened — tap a header to expand/collapse; toggles inside still work as usual. */
document.querySelectorAll("#view-settings .card, #toolsCard, #attackPanel").forEach(function(card){
  var head = card.querySelector("h2");
  if (!head) return;
  var body = document.createElement("div");
  body.className = "set-body";
  var inner = document.createElement("div");
  inner.className = "set-inner";
  while (head.nextSibling) inner.appendChild(head.nextSibling);
  body.appendChild(inner);
  card.appendChild(body);
  var chev = document.createElement("span");
  chev.className = "set-chev";
  chev.innerHTML = icon("expand_more", "ic sm");
  head.appendChild(chev);
  head.classList.add("set-head");
  head.setAttribute("tabindex", "0");
  head.setAttribute("role", "button");
  head.setAttribute("aria-expanded", "false");
  function toggleSetCard(){
    var open = card.classList.toggle("open");
    head.setAttribute("aria-expanded", open ? "true" : "false");
  }
  head.addEventListener("click", toggleSetCard);
  head.addEventListener("keydown", function(e){
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleSetCard(); }
  });
});
applySettingsUI();
loadSettings();
</script>
</body>
</html>`;
function readBody(req, limit) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        req.on("data", (d) => {
            size += d.length;
            if (size > limit) {
                req.destroy();
                reject(new Error("body too large"));
                return;
            }
            chunks.push(d);
        });
        req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
        req.on("error", reject);
    });
}
function json(res, code, obj) {
    res.writeHead(code, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
    res.end(JSON.stringify(obj));
}
function startUi(port = 8790) {
    const server = node_http_1.default.createServer((req, res) => {
        const url = req.url ?? "/";
        if (req.method === "GET" && (url === "/" || url === "/index.html")) {
            res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
            res.end(HTML);
            return;
        }
        if (req.method === "GET" && url === "/health") {
            json(res, 200, { ok: true, app: "LabScope UI", design: "Material You (Android 15)", config: (0, config_1.configPath)() });
            return;
        }
        if (req.method === "GET" && url === "/history") {
            json(res, 200, { entries: hist.loadHistory().slice(-20).reverse(), path: hist.historyPath() });
            return;
        }
        if (req.method === "POST" && url === "/history/clear") {
            hist.clearHistory();
            json(res, 200, { ok: true });
            return;
        }
        if (req.method === "GET" && url === "/config") {
            json(res, 200, { config: (0, config_1.loadConfig)(), path: (0, config_1.configPath)() });
            return;
        }
        if (req.method === "POST" && url === "/config") {
            readBody(req, 50_000)
                .then((body) => {
                let parsed = {};
                try {
                    parsed = JSON.parse(body || "{}");
                }
                catch {
                    json(res, 400, { error: "bad json" });
                    return;
                }
                const incoming = (parsed.config ?? parsed);
                const clean = (0, config_1.saveConfig)((0, config_1.sanitizeConfig)(incoming, (0, config_1.loadConfig)()));
                json(res, 200, { ok: true, config: clean, path: (0, config_1.configPath)() });
            })
                .catch(() => { if (!res.headersSent)
                json(res, 400, { error: "bad request" }); });
            return;
        }
        if (req.method === "POST" && url === "/proxy-test") {
            readBody(req, 20_000)
                .then(async (body) => {
                let parsed = {};
                try {
                    parsed = JSON.parse(body || "{}");
                }
                catch {
                    json(res, 400, { error: "bad json" });
                    return;
                }
                const mode = String(parsed.mode ?? "off");
                const t0 = Date.now();
                try {
                    if (mode === "tor-auto") {
                        const listening = await new Promise((resolve) => {
                            const s = (0, node_net_1.connect)({ host: "127.0.0.1", port: 9150, timeout: 1500 });
                            s.once("connect", () => { s.destroy(); resolve(true); });
                            s.once("error", () => resolve(false));
                            s.once("timeout", () => { s.destroy(); resolve(false); });
                        });
                        json(res, 200, listening
                            ? { ok: true, detail: `Tor SOCKS listening on 127.0.0.1:9150 (${Date.now() - t0} ms)` }
                            : { ok: false, detail: "Tor SOCKS not listening on 9150 \u2014 tor-auto will start the tor binary if installed" });
                        return;
                    }
                    const urlStr = typeof parsed.url === "string" ? parsed.url.trim() : "";
                    const prev = (0, net_1.getProxyUrl)();
                    if (!(0, net_1.setProxy)(urlStr || null)) {
                        json(res, 200, { ok: false, detail: "invalid proxy URL (use socks5://host:port or http://host:port)" });
                        return;
                    }
                    try {
                        const sock = await (0, net_1.connectViaProxy)("example.com", 80);
                        const head = await new Promise((resolve, reject) => {
                            const to = setTimeout(() => reject(new Error("read timeout")), 6000);
                            sock.once("data", (d) => { clearTimeout(to); resolve(d.toString("latin1").slice(0, 60).replace(/\s+/g, " ").trim()); });
                            sock.once("error", (e) => { clearTimeout(to); reject(e); });
                            sock.write("GET / HTTP/1.0\r\nHost: example.com\r\n\r\n");
                        });
                        try {
                            sock.destroy();
                        }
                        catch { /* ignore */ }
                        json(res, 200, { ok: true, detail: `${(0, net_1.maskedProxyUrl)()} reached example.com:80 (${Date.now() - t0} ms) \u2014 ${head.slice(0, 40)}` });
                    }
                    finally {
                        (0, net_1.setProxy)(prev);
                    }
                }
                catch (e) {
                    json(res, 200, { ok: false, detail: String(e?.message ?? e).slice(0, 160) });
                }
            })
                .catch(() => { if (!res.headersSent)
                json(res, 400, { error: "bad request" }); });
            return;
        }
        if (req.method === "POST" && url === "/llm-probe") {
            readBody(req, 20_000)
                .then(async (body) => {
                let parsed = {};
                try {
                    parsed = JSON.parse(body || "{}");
                }
                catch {
                    json(res, 400, { error: "bad json" });
                    return;
                }
                const prev = (0, net_1.getProxyUrl)();
                try {
                    const mode = String(parsed.proxyMode ?? "off");
                    if (mode === "custom")
                        (0, net_1.setProxy)(String(parsed.proxyUrl ?? "") || null);
                    else if (mode === "tor-auto")
                        (0, net_1.setProxy)("socks5://127.0.0.1:9150");
                    const poolEntries = researcher.normalizePool(parsed.entries);
                    const poolResults = await researcher.probePool(poolEntries);
                    const presetResults = await researcher.probeEndpoints();
                    const poolUrls = new Set(poolEntries.map((e) => e.url));
                    const results = [
                        ...poolResults.map((r) => ({ ...r, source: "pool" })),
                        ...presetResults.filter((x) => !poolUrls.has(x.url)).map((r) => ({ ...r, source: "preset" })),
                    ];
                    json(res, 200, { results });
                }
                catch (e) {
                    json(res, 200, { results: [], error: String(e?.message ?? e).slice(0, 160) });
                }
                finally {
                    (0, net_1.setProxy)(prev);
                }
            })
                .catch(() => { if (!res.headersSent)
                json(res, 400, { error: "bad request" }); });
            return;
        }
        if (req.method === "GET" && url === "/payloads") {
            json(res, 200, { payloads: apkbuilder_1.INJECT_PAYLOADS.map((p) => ({ id: p.id, label: p.label, simulates: p.simulates })) });
            return;
        }
        if (req.method === "GET" && url.startsWith("/download")) {
            try {
                const q = new URL("http://local" + url).searchParams;
                const dir = q.get("build") ?? "";
                const file = q.get("file") ?? "";
                if (!/^[a-z0-9_-]+$/i.test(dir) || !/^[a-z0-9_.-]+$/i.test(file) || file.includes("..")) {
                    json(res, 400, { error: "bad file reference" });
                    return;
                }
                const base = (0, node_path_1.resolve)(process.cwd(), "labscan-builds");
                const p = (0, node_path_1.resolve)(base, dir, file);
                if (!p.startsWith(base) || !(0, node_fs_1.existsSync)(p) || !(0, node_fs_1.statSync)(p).isFile()) {
                    json(res, 404, { error: "not found" });
                    return;
                }
                const ctype = file.endsWith(".zip") ? "application/zip"
                    : file.endsWith(".apk") ? "application/vnd.android.package-archive"
                        : file.endsWith(".json") ? "application/json"
                            : "application/octet-stream";
                res.writeHead(200, { "content-type": ctype, "content-disposition": 'attachment; filename="' + file + '"' });
                (0, node_fs_1.createReadStream)(p).pipe(res);
            }
            catch {
                if (!res.headersSent)
                    json(res, 500, { error: "download failed" });
            }
            return;
        }
        if (req.method === "POST" && url === "/apkbuild") {
            readBody(req, 64_000_000)
                .then(async (body) => {
                let parsed = {};
                try {
                    parsed = JSON.parse(body || "{}");
                }
                catch {
                    json(res, 400, { error: "bad json" });
                    return;
                }
                try {
                    const kind = String(parsed.kind ?? "url");
                    const payloadIds = Array.isArray(parsed.payloadIds) ? parsed.payloadIds.filter((x) => typeof x === "string").slice(0, 24) : [];
                    const appName = typeof parsed.appName === "string" && parsed.appName.trim() ? parsed.appName.trim().slice(0, 60) : undefined;
                    const packageId = typeof parsed.packageId === "string" && /^[a-zA-Z][\w.]{2,80}$/.test(parsed.packageId) ? parsed.packageId : undefined;
                    const buildDir = Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8);
                    const outDir = (0, node_path_1.join)(process.cwd(), "labscan-builds", buildDir);
                    (0, node_fs_1.mkdirSync)(outDir, { recursive: true });
                    let mode = "build";
                    let result;
                    if (kind === "url") {
                        const u = String(parsed.url ?? "").trim();
                        if (!/^https?:\/\//i.test(u)) {
                            json(res, 400, { error: "URL must start with http:// or https://" });
                            return;
                        }
                        result = await (0, apkbuilder_1.buildApk)({ kind: "url", url: u }, { appName, packageId, inject: payloadIds, outDir });
                    }
                    else if (kind === "html") {
                        const html = String(parsed.html ?? "");
                        if (!html.trim()) {
                            json(res, 400, { error: "empty HTML" });
                            return;
                        }
                        result = await (0, apkbuilder_1.buildApk)({ kind: "html", html: html.slice(0, 2_000_000) }, { appName, packageId, inject: payloadIds, outDir });
                    }
                    else {
                        const fileB64 = String(parsed.fileB64 ?? "");
                        const fileName = String(parsed.fileName ?? "upload.bin").replace(/[^a-z0-9_.-]/gi, "_").slice(0, 80);
                        if (!fileB64) {
                            json(res, 400, { error: "missing file" });
                            return;
                        }
                        const buf = Buffer.from(fileB64, "base64");
                        if (!buf.length) {
                            json(res, 400, { error: "bad file data" });
                            return;
                        }
                        const srcPath = (0, node_path_1.join)(outDir, fileName);
                        (0, node_fs_1.writeFileSync)(srcPath, buf);
                        const lower = fileName.toLowerCase();
                        if (lower.endsWith(".apk") || lower.endsWith(".js")) {
                            mode = "inject";
                            result = (0, apkbuilder_1.injectArtifact)(srcPath, payloadIds, outDir);
                        }
                        else if (lower.endsWith(".zip")) {
                            result = await (0, apkbuilder_1.buildApk)({ kind: "zip", zipPath: srcPath }, { appName, packageId, inject: payloadIds, outDir });
                        }
                        else {
                            result = await (0, apkbuilder_1.buildApk)({ kind: "html", html: buf.toString("utf8").slice(0, 2_000_000) }, { appName, packageId, inject: payloadIds, outDir });
                        }
                    }
                    const files = (0, node_fs_1.readdirSync)(outDir).filter((f) => f !== (0, node_path_1.basename)(String(parsed.fileName ?? ""))).slice(0, 40);
                    json(res, 200, { ok: true, mode, dir: buildDir, files, result });
                }
                catch (e) {
                    json(res, 500, { error: String(e) });
                }
            })
                .catch(() => { if (!res.headersSent)
                json(res, 400, { error: "bad request" }); });
            return;
        }
        if (req.method === "POST" && url === "/scan") {
            readBody(req, 2_000_000)
                .then(async (body) => {
                let opts = {};
                try {
                    opts = JSON.parse(body || "{}");
                }
                catch {
                    json(res, 400, { error: "bad json" });
                    return;
                }
                const cfg = (0, config_1.loadConfig)();
                const effortRaw = opts.effort === undefined ? cfg.defaultEffort : parseFloat(String(opts.effort));
                const effort = Number.isNaN(effortRaw) ? cfg.defaultEffort : Math.round(Math.min(3, Math.max(1, effortRaw)) * 100) / 100;
                const toRaw = parseInt(String(opts.timeoutMs ?? cfg.timeoutMs), 10);
                const timeoutMs = Number.isNaN(toRaw) ? cfg.timeoutMs : Math.min(5000, Math.max(200, toRaw));
                const str = (v, max, def) => typeof v === "string" && v.trim() ? v.trim().slice(0, max) : def;
                const sanitizeImported = (v) => {
                    if (!Array.isArray(v))
                        return undefined;
                    const out = [];
                    for (const f of v.slice(0, 200)) {
                        if (!f || typeof f !== "object")
                            continue;
                        const o = f;
                        const title = typeof o.title === "string" ? o.title.trim().slice(0, 200) : "";
                        if (!title)
                            continue;
                        out.push({
                            severity: (typeof o.severity === "string" ? o.severity : "INFO").toUpperCase().slice(0, 20),
                            section: typeof o.section === "string" ? o.section.slice(0, 80) : "",
                            title,
                            detail: typeof o.detail === "string" ? o.detail.slice(0, 400) : "",
                        });
                    }
                    return out.length ? out : undefined;
                };
                res.writeHead(200, {
                    "content-type": "text/event-stream",
                    "cache-control": "no-cache",
                    connection: "keep-alive",
                });
                const send = (obj) => { res.write("data: " + JSON.stringify(obj) + "\n\n"); };
                const coolSec = cfg.scanCooldownSec;
                const parsed = (0, targets_1.parseTargets)(String(opts.target ?? ""));
                for (const note of parsed.notes)
                    send({ type: "step", msg: note });
                for (const rej of parsed.rejected)
                    send({ type: "step", msg: `rejected: ${rej.raw} \u2014 ${rej.note}` });
                if (!parsed.targets.length) {
                    send({ type: "error", message: "No valid targets \u2014 enter URLs, domains, IPs or CIDR ranges (one per line)." });
                    res.end();
                    return;
                }
                const scopeList = String(cfg.scanScope ?? "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
                if (scopeList.length) {
                    for (let i = parsed.targets.length - 1; i >= 0; i--) {
                        const rawT = parsed.targets[i].toLowerCase();
                        const host = rawT.replace(/^[a-z]+:\/\//, "").split(/[\/:?#]/)[0];
                        const ok = scopeList.some((a) => host === a || host.endsWith("." + a) || host.includes(a));
                        if (!ok) {
                            send({ type: "step", msg: `rejected: ${parsed.targets[i]} \u2014 outside your scope allowlist` });
                            parsed.targets.splice(i, 1);
                        }
                    }
                    if (!parsed.targets.length) {
                        send({ type: "error", message: "Every target is outside your scope allowlist — adjust it in Settings." });
                        res.end();
                        return;
                    }
                }
                const hackMode = ["focused", "aggressive", "full"].includes(String(opts.autoHack ?? "")) ? String(opts.autoHack) : "";
                const applyHack = (o) => {
                    if (!hackMode)
                        return o;
                    o.autoHack = hackMode;
                    o.effort = hackMode === "focused" ? 2.2 : hackMode === "aggressive" ? 2.6 : 3;
                    o.activeProbes = true;
                    o.aiAttack = true;
                    if (hackMode !== "focused")
                        o.hackerMode = true;
                    return o;
                };
                const single = parsed.targets.length === 1;
                const pxRaw = String(opts.proxyMode ?? cfg.proxyMode);
                const pxMode = (pxRaw === "off" || pxRaw === "custom" || pxRaw === "tor-auto" ? pxRaw : cfg.proxyMode);
                const mkOpts = (t) => ({
                    target: t,
                    effort,
                    authorised: !!opts.authorised,
                    bruteLogin: opts.bruteLogin === undefined ? cfg.labLoginEnabled : !!opts.bruteLogin,
                    credsText: opts.credsText ? String(opts.credsText) : cfg.labLoginCreds || undefined,
                    loginUrl: str(opts.loginUrl, 400, "") || cfg.labLoginUrl || undefined,
                    userField: str(opts.userField, 80, "") || cfg.labLoginUserField,
                    passField: str(opts.passField, 80, "") || cfg.labLoginPassField,
                    timeoutMs,
                    subdomains: opts.subdomains === undefined ? cfg.subdomains : !!opts.subdomains,
                    paths: opts.paths === undefined ? cfg.paths : !!opts.paths,
                    whois: opts.whois === undefined ? cfg.whoisGeo : !!opts.whois,
                    techFingerprint: opts.techFingerprint === undefined ? cfg.techFingerprint : !!opts.techFingerprint,
                    headerQuality: opts.headerQuality === undefined ? cfg.headerQuality : !!opts.headerQuality,
                    mixedContent: opts.mixedContent === undefined ? cfg.mixedContent : !!opts.mixedContent,
                    errorHandling: opts.errorHandling === undefined ? cfg.errorHandling : !!opts.errorHandling,
                    openRedirect: opts.openRedirect === undefined ? cfg.openRedirect : !!opts.openRedirect,
                    hostInjection: opts.hostInjection === undefined ? cfg.hostInjection : !!opts.hostInjection,
                    dirListing: opts.dirListing === undefined ? cfg.dirListing : !!opts.dirListing,
                    wellKnown: opts.wellKnown === undefined ? cfg.wellKnown : !!opts.wellKnown,
                    emailSec: opts.emailSec === undefined ? cfg.emailSec : !!opts.emailSec,
                    dnsSecurity: opts.dnsSecurity === undefined ? cfg.dnsSecurity : !!opts.dnsSecurity,
                    serviceExposure: opts.serviceExposure === undefined ? cfg.serviceExposure : !!opts.serviceExposure,
                    certIntel: opts.certIntel === undefined ? cfg.certIntel : !!opts.certIntel,
                    tlsDeep: opts.tlsDeep === undefined ? cfg.tlsDeep : !!opts.tlsDeep,
                    userAgent: cfg.userAgent || undefined,
                    requestDelayMs: cfg.requestDelayMs || undefined,
                    ports: (() => {
                        const pl = String(cfg.scanPorts || "").split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => !Number.isNaN(n) && n > 0 && n < 65536);
                        return pl.length ? pl : undefined;
                    })(),
                    tls: opts.tls === undefined ? cfg.tlsAudit : !!opts.tls,
                    deepHttp: opts.deepHttp === undefined ? cfg.deepHttp : !!opts.deepHttp,
                    exposureProbes: opts.exposureProbes === undefined ? cfg.exposureProbes : !!opts.exposureProbes,
                    smartProbes: opts.smartProbes === undefined ? cfg.smartProbes : !!opts.smartProbes,
                    activeProbes: opts.activeProbes === undefined ? cfg.activeProbes : !!opts.activeProbes,
                    udp: opts.udp === undefined ? cfg.udpScan : !!opts.udp,
                    reverse: opts.reverse === undefined ? cfg.reverseEngineering : !!opts.reverse,
                    aiAttack: opts.aiAttack === undefined ? cfg.aiAttack : !!opts.aiAttack,
                    llmResearch: opts.llmResearch === undefined ? cfg.llmResearch : !!opts.llmResearch,
                    llmEndpoint: str(opts.llmEndpoint, 400, "") || cfg.llmEndpoint || undefined,
                    llmEndpoints: (() => { const pv = researcher.normalizePool(opts.llmEndpoints); return pv.length ? pv : cfg.llmEndpoints; })(),
                    llmNextIndex: (() => { const v = parseInt(String(opts.llmNextIndex ?? cfg.llmNextIndex), 10); return Number.isNaN(v) ? 0 : Math.min(11, Math.max(0, v)); })(),
                    llmMode: researcher.normalizeLlmMode(opts.llmMode ?? cfg.llmMode),
                    hackerMode: opts.hackerMode === undefined ? cfg.hackerMode : !!opts.hackerMode,
                    proxyMode: pxMode,
                    proxyUrl: str(opts.proxyUrl, 500, "") || cfg.proxyUrl || undefined,
                    importedFindings: sanitizeImported(opts.importedFindings),
                    dohUrl: str(opts.dohUrl, 300, "") || cfg.dohUrl || undefined,
                    labLoginMax: (() => { const v = parseInt(String(opts.labLoginMax ?? cfg.labLoginMaxAttempts), 10); return Number.isNaN(v) ? cfg.labLoginMaxAttempts : Math.min(250, Math.max(10, v)); })(),
                });
                const results = [];
                const combSummary = [];
                const combCounts = { PASS: 0, WARN: 0, FAIL: 0, INFO: 0 };
                let combText = "";
                let combMd = "";
                const combJson = [];
                try {
                    for (let i = 0; i < parsed.targets.length; i++) {
                        const t = parsed.targets[i];
                        const prefix = single ? "" : `[${i + 1}/${parsed.targets.length}] `;
                        const cool = hist.cooldownState(t, coolSec);
                        if (cool.blocked && cool.last) {
                            const ago = Math.max(0, Math.round((Date.now() - cool.last.ts) / 1000));
                            if (single) {
                                send({ type: "error", message: `Blocked by scan memory: ${t} finished ${ago}s ago \u2014 same-target cooldown is ${coolSec}s (saves time/energy; Settings \u2192 Scan memory). Last run: ${hist.describeLast(cool.last)}` });
                                res.end();
                                return;
                            }
                            send({ type: "step", msg: prefix + `skipped \u2014 scan memory cooldown (${ago}s ago)` });
                            results.push({ target: t, skipped: true, reason: `cooldown \u2014 scanned ${ago}s ago`, summary: [], findings: [], counts: {} });
                            combSummary.push(`${t}: skipped (cooldown)`);
                            continue;
                        }
                        const r = new report_1.Report();
                        try {
                            const code = await (0, scan_1.runScan)(applyHack(mkOpts(t)), r, (msg) => send({ type: "step", msg: prefix + msg }));
                            const meta = {
                                target: t,
                                effort,
                                effortName: (0, scan_1.effortName)(effort),
                                authorised: !!opts.authorised,
                                date: new Date().toISOString(),
                            };
                            const ev = {
                                target: t, code,
                                text: r.toText(false),
                                md: r.toMarkdown(meta),
                                json: r.toJSON(meta),
                                summary: r.summary,
                                findings: r.findings,
                                counts: r.counts(),
                                analyst: r.analyst,
                                researcher: r.researcherText || "",
                                researcherEndpoint: r.researcherEndpoint || "",
                                researcherMs: r.researcherMs || 0,
                                researcherMode: r.researcherMode || "",
                                hackerCracked: r.hackerCracked,
                                hackerDetail: r.hackerDetail,
                            };
                            if (single) {
                                send({ type: "done", ...ev });
                            }
                            else {
                                results.push(ev);
                                const c = r.counts();
                                const parts = ["PASS", "WARN", "FAIL", "INFO"].filter((k) => c[k]).map((k) => `${c[k]} ${k.toLowerCase()}`);
                                combSummary.push(`${t}: ${(r.summary && r.summary[0]) || "scanned"}${parts.length ? ` (${parts.join(", ")})` : ""}`);
                                for (const k of ["PASS", "WARN", "FAIL", "INFO"])
                                    combCounts[k] += c[k] || 0;
                                combText += (combText ? "\n\n" : "") + r.toText(false);
                                combMd += (combMd ? "\n\n---\n\n" : "") + r.toMarkdown(meta);
                                try {
                                    combJson.push(JSON.parse(r.toJSON(meta)));
                                }
                                catch { /* ignore */ }
                            }
                        }
                        catch (e) {
                            if (single)
                                throw e;
                            results.push({ target: t, error: String(e?.message ?? e) });
                            combSummary.push(`${t}: failed (${String(e?.message ?? e)})`);
                        }
                    }
                    if (!single) {
                        send({
                            type: "done", multi: true, results,
                            summary: combSummary,
                            text: combText,
                            md: combMd,
                            json: JSON.stringify({ multi: true, targets: parsed.targets, results: combJson }, null, 2),
                            counts: combCounts,
                        });
                    }
                }
                catch (e) {
                    send({ type: "error", message: String(e?.message ?? e) });
                }
                res.end();
            })
                .catch(() => { if (!res.headersSent)
                json(res, 400, { error: "bad request" }); });
            return;
        }
        res.writeHead(404, { "content-type": "text/plain" });
        res.end("not found");
    });
    server.listen(port, "0.0.0.0", () => {
        console.log(`LabScope UI running: http://127.0.0.1:${port}`);
        console.log(`On the same phone, open that address in your browser.`);
        console.log(`Config file: ${(0, config_1.configPath)()}`);
    });
}
