"use strict";

// Sample messages for the three example buttons. They are made up.
const EXAMPLES = {
  prize: "Congratulations! Your mobile number has won a television in our anniversary lucky draw. Pay the Rs 3,200 delivery fee today to claim it.",
  link: "Tapai ko mobile banking aaja rati dekhi band hunechha. Chalu rakhna yo link ma password halnuhos: bit.ly/bank-chalu",
  code: "639204 is your sign-in code. Our staff will never ask for it. Do not share it with anyone.",
};

const MAX_CHARACTERS = 5000;   // the server's limit

const $ = (id) => document.getElementById(id);
const form = $("form");
const message = $("message");
const checkButton = $("check");
const result = $("result");
const errorLine = $("error");

let strings = null;       // translations from i18n.json
let language = "en";
let lastResult = null;    // kept so switching language does not need a new check
let errorKey = null;
let requestNumber = 0;    // lets a newer check or an edit discard an older answer
let modelOff = false;     // true when the server says the AI model is not running

// Storage can be blocked by the browser, so it is only ever a convenience.
function savedLanguage() {
  try { return localStorage.getItem("language"); } catch { return null; }
}
function saveLanguage(value) {
  try { localStorage.setItem("language", value); } catch { /* not important */ }
}

function t(key, values = {}) {
  let text = (strings && strings[language][key]) || key;
  for (const [name, value] of Object.entries(values)) text = text.replace(`{${name}}`, value);
  return text;
}

// Only textContent is used: message text, links and AI reasons are untrusted.
function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function applyLanguage() {
  document.documentElement.lang = language;
  document.title = t("title");
  for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
  for (const node of document.querySelectorAll("[data-i18n-placeholder]")) node.placeholder = t(node.dataset.i18nPlaceholder);
  const toggle = $("language");
  toggle.textContent = t("other_language");
  toggle.lang = language === "en" ? "ne" : "en";
  if (checkButton.disabled) checkButton.textContent = t("checking");
  if (errorKey) errorLine.textContent = t(errorKey);
  if (lastResult) render(lastResult);
}

function showError(key) {
  errorKey = key;
  errorLine.textContent = key ? t(key) : "";
  errorLine.hidden = !key;
}

// Before a check the page shows what it looks for, and whether the model is off.
// After a check, the result takes their place and carries its own notice.
function showWaiting() {
  $("waiting").hidden = !result.hidden;
  $("model-off").hidden = !(modelOff && result.hidden);
}

function fillList(list, items) {
  list.replaceChildren(...items.map((item) => element("li", item)));
}

function render(data) {
  const verdict = $("verdict");
  verdict.dataset.verdict = data.verdict;
  $("verdict-title").textContent = t(`verdict_${data.verdict}`);

  const type = $("verdict-type");
  type.hidden = data.scam_type === "none";
  type.textContent = t("type", { type: t(`type_${data.scam_type}`) });

  const score = Math.round(data.score * 100);
  $("verdict-score").textContent = t("score", { score });
  const filled = Math.round(score / 10);
  $("meter").replaceChildren(...Array.from({ length: 10 }, (_, i) => {
    const segment = element("span", undefined, i < filled ? "on" : "");
    segment.style.setProperty("--i", i);
    return segment;
  }));

  $("partial").hidden = data.engines.llm !== null;
  if (data.engines.llm !== null) modelOff = false;   // it has started since the page loaded

  const nepali = language === "ne";
  const reasons = nepali ? data.reasons_ne : data.reasons;
  $("why-block").hidden = reasons.length === 0;
  fillList($("reasons"), reasons);
  fillList($("advice"), nepali ? data.advice_ne : data.advice);

  $("links-block").hidden = data.urls.length === 0;
  $("links").replaceChildren(...data.urls.map((link) => {
    const item = element("li");
    const tags = link.flags.length ? link.flags.map((flag) => t(`flag_${flag}`)) : [t("link_clean")];
    item.append(element("code", link.url), ...tags.map((tag) => element("span", tag)));   // text only, never clickable
    return item;
  }));

  const engines = [["engine_rules", data.engines.rules, "not_run"],
                   ["engine_url", data.engines.url, "no_links"],
                   ["engine_llm", data.engines.llm, "not_run"]];
  $("engines").replaceChildren(...engines.flatMap(([name, value, missing]) => [
    element("dt", t(name)),
    element("dd", value === null ? t(missing) : `${Math.round(value * 100)} / 100`),
  ]));

  result.hidden = false;
  showWaiting();
}

function discardResult() {
  requestNumber += 1;
  lastResult = null;
  result.hidden = true;
  showWaiting();
  checkButton.disabled = false;
  checkButton.textContent = t("check");
  showError(null);
}

async function check() {
  discardResult();
  const text = message.value;
  if (!text.trim()) {
    showError("empty");
    message.focus();
    return;
  }
  // Counted the same way as the server. The box never cuts a message short,
  // because the part that gets cut could be the dangerous link.
  if ([...text].length > MAX_CHARACTERS) {
    showError("too_long");
    return;
  }
  const mine = requestNumber;
  checkButton.disabled = true;
  checkButton.textContent = t("checking");
  try {
    const response = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (mine !== requestNumber) return;      // the message changed while we waited
    lastResult = data;
    render(data);
    result.focus({ preventScroll: true });
    // On a wide screen the answer is already beside the message.
    if (!matchMedia("(min-width: 60rem)").matches) result.scrollIntoView({ block: "start" });
  } catch {
    if (mine !== requestNumber) return;
    showError("failed");
  }
  checkButton.disabled = false;
  checkButton.textContent = t("check");
}

form.addEventListener("submit", (event) => { event.preventDefault(); check(); });
message.addEventListener("input", discardResult);
message.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) { event.preventDefault(); check(); }
});
$("clear").addEventListener("click", () => { message.value = ""; discardResult(); message.focus(); });
for (const chip of document.querySelectorAll("[data-example]")) {
  chip.addEventListener("click", () => { message.value = EXAMPLES[chip.dataset.example]; check(); });
}
$("language").addEventListener("click", () => {
  language = language === "en" ? "ne" : "en";
  saveLanguage(language);
  applyLanguage();
});

async function start() {
  strings = await (await fetch("/static/i18n.json")).json();
  language = savedLanguage() === "ne" ? "ne" : "en";
  applyLanguage();
  try {
    const status = await (await fetch("/status")).json();
    modelOff = !status.llm.available;
    showWaiting();
  } catch { /* the check itself will report a problem */ }
}
start();
