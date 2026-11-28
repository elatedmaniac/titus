function f(el: HTMLElement, text: string) {
  // ruleid: markup-sink
  el.innerHTML = text;
  // ruleid: markup-sink
  el.innerHTML = "";
  // ruleid: markup-sink
  el.insertAdjacentHTML("beforeend", text);
  // ruleid: markup-sink
  document.write(text);
  // ruleid: markup-sink
  eval(text);
  // ruleid: markup-sink
  new DOMParser().parseFromString(text, "text/html");
  // ok: markup-sink
  el.textContent = text;
  // ok: markup-sink
  el.replaceChildren(document.createTextNode(text));
}
