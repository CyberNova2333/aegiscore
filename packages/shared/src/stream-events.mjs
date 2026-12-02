// SPDX-License-Identifier: AGPL-3.0-only
// Bounded, owned snapshots of non-text stream events, ordered against pending text.
const encoder = new TextEncoder();

export class OrderedStreamEvents {
  #events = [];
  #bytes = 0;
  get bytes() { return this.#bytes; }
  get size() { return this.#events.length; }

  enqueue(chunk, offset, maxBytes, textBytes = 0) {
    const json = JSON.stringify(chunk);
    if (typeof json !== 'string') throw new TypeError('Stream event must be JSON data.');
    const bytes = encoder.encode(json).byteLength;
    if (this.#events.length >= 64 || textBytes + this.#bytes + bytes > maxBytes) {
      throw new RangeError('Stream event buffer exceeded its limit.');
    }
    const owned = JSON.parse(json);
    this.#events.push({ chunk: owned, offset, bytes });
    this.#bytes += bytes;
    return owned;
  }

  replaceLast(chunk, maxBytes, textBytes = 0) {
    if (!this.#events.length) throw new Error('No pending stream event.');
    const last = this.#events[this.#events.length - 1];
    const json = JSON.stringify(chunk);
    if (typeof json !== 'string') throw new TypeError('Stream event must be JSON data.');
    const bytes = encoder.encode(json).byteLength;
    if (textBytes + (this.#bytes - last.bytes) + bytes > maxBytes) {
      throw new RangeError('Stream event buffer exceeded its limit.');
    }
    const owned = JSON.parse(json);
    this.#events[this.#events.length - 1] = { chunk: owned, offset: last.offset, bytes };
    this.#bytes = this.#bytes - last.bytes + bytes;
    return owned;
  }

  remap(oldText, newText) {
    if (oldText === newText || !this.#events.length) return;
    let prefix = 0;
    while (prefix < oldText.length && prefix < newText.length && oldText[prefix] === newText[prefix]) prefix += 1;
    let oldEnd = oldText.length;
    let newEnd = newText.length;
    while (oldEnd > prefix && newEnd > prefix && oldText[oldEnd - 1] === newText[newEnd - 1]) {
      oldEnd -= 1;
      newEnd -= 1;
    }
    const delta = newText.length - oldText.length;
    for (const event of this.#events) {
      // Events within a rewritten span follow its replacement. Untouched prefix
      // and suffix events retain their position relative to the surviving text.
      if (event.offset >= oldEnd) event.offset += delta;
      else if (event.offset > prefix) event.offset = newEnd;
      event.offset = Math.max(0, Math.min(newText.length, event.offset));
    }
  }

  release(prefix, redacted = false) {
    const cut = prefix.length;
    const chunks = [];
    let cursor = 0;
    const emitText = end => {
      if (end > cursor) chunks.push({ type: 'text', text: prefix.slice(cursor, end), ...(redacted ? { redacted: true } : {}) });
      cursor = end;
    };
    while (this.#events.length && this.#events[0].offset <= cut) {
      const event = this.#events.shift();
      let end = Math.max(cursor, Math.min(cut, event.offset));
      if (end > cursor && end < cut && /[\uD800-\uDBFF]/.test(prefix[end - 1]) && /[\uDC00-\uDFFF]/.test(prefix[end])) end -= 1;
      emitText(end);
      chunks.push(event.chunk);
      this.#bytes -= event.bytes;
    }
    emitText(cut);
    for (const event of this.#events) event.offset -= cut;
    return chunks;
  }

  clear() {
    this.#events = [];
    this.#bytes = 0;
  }
}
