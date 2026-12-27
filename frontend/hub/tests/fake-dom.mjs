// The few DOM features the Hub pages use. Writing markup is an error.
import { readFileSync } from 'node:fs';

class Element {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.attributes = {};
    this.listeners = {};
    this.text = '';
  }

  get textContent() {
    return this.text + this.children.map((child) => child.textContent).join('');
  }

  set textContent(value) {
    this.text = String(value);
    this.children = [];
  }

  set innerHTML(_value) { throw new Error('innerHTML is not allowed'); }

  set outerHTML(_value) { throw new Error('outerHTML is not allowed'); }

  insertAdjacentHTML() { throw new Error('insertAdjacentHTML is not allowed'); }

  append(...nodes) { this.children.push(...nodes); }

  replaceChildren(...nodes) {
    this.text = '';
    this.children = nodes;
  }

  setAttribute(name, value) { this.attributes[name] = value; }

  removeAttribute(name) { delete this.attributes[name]; }

  addEventListener(type, listener) { this.listeners[type] = listener; }

  click() { return this.listeners.click(); }

  find(tag) {
    const here = this.tagName === tag.toUpperCase() ? [this] : [];
    return here.concat(this.children.flatMap((child) => child.find(tag)));
  }
}

export function fakeDocument(htmlUrl) {
  const byId = new Map();
  for (const [, tag, id] of readFileSync(htmlUrl, 'utf8').matchAll(/<([a-z0-9]+)[^>]*\sid="([^"]+)"/g)) {
    byId.set(id, new Element(tag));
  }
  return {
    createElement: (tag) => new Element(tag),
    getElementById: (id) => {
      if (!byId.has(id)) throw new Error(`no element ${id}`);
      return byId.get(id);
    },
  };
}
