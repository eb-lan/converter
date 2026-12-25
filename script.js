"use strict";

const input = document.querySelector("#input");
const action = document.querySelector("#action");
const results = document.querySelector("#results");
const message = document.querySelector("#message");
const template = document.querySelector("#result");
const promptCopy = "Нажмите на ключ, чтобы скопировать";

function renderResult(link) {
  const card = template.content.cloneNode(true);
  if (!link) return card;
  const badge = card.querySelector(".badge");
  badge.hidden = false;
  badge.textContent = link.protocol.toUpperCase();
  const button = card.querySelector(".key");
  const text = button.querySelector("span");
  const hint = card.querySelector(".hint");
  const icon = button.querySelector("svg");
  const original = icon.cloneNode(true);
  text.textContent = link.url;
  hint.textContent = promptCopy;
  button.disabled = false;
  button.setAttribute("aria-label", "Скопировать ключ " + badge.textContent);
  let timer;
  button.addEventListener("click", async () => {
    clearTimeout(timer);
    try {
      await navigator.clipboard.writeText(link.url);
      hint.textContent = "Скопировано";
      const check = document.createElementNS(icon.namespaceURI, "path");
      check.setAttribute("d", "M4 12l5 5L20 6");
      icon.replaceChildren(check);
      timer = setTimeout(() => {
        icon.replaceChildren(...original.cloneNode(true).childNodes);
        hint.textContent = promptCopy;
      }, 1800);
    } catch {
      const range = document.createRange();
      range.selectNodeContents(text);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      hint.textContent = "Ключ выделен. Скопируйте его вручную.";
    }
  });
  return card;
}

function update() {
  const filled = Boolean(input.value);
  action.classList.toggle("clear", filled);
  action.querySelector("span").textContent = filled ? "Очистить" : "Вставить";
  const result = input.value.trim() ? convert(input.value) : { links: [], message: "" };
  message.textContent = result.message;
  input.setAttribute("aria-invalid", String(Boolean(result.message && !result.links.length)));
  results.replaceChildren();
  if (!result.links.length) results.append(renderResult());
  for (const link of result.links) results.append(renderResult(link));
}

input.addEventListener("input", update);
action.addEventListener("click", async () => {
  try {
    const value = input.value ? "" : await navigator.clipboard.readText();
    input.value = value;
    update();
  } catch {
    message.textContent = "Нет доступа к буферу обмена. Вставьте JSON вручную.";
  }
  input.focus();
});
update();
