/**
 * Address parsing and CIDR containment, for the platform's shared rule-condition contract.
 *
 * Written against nothing but the language. This module runs in a V8 isolate
 * with no `node:` builtins, so `net.isIP` and `Buffer` are both out of reach and
 * the parsing is done here by hand. `agents/edge/test/rules.test.mjs` runs the
 * shared vectors over it, which is what keeps this in step with the runtimes
 * that do have a parser in their standard library.
 */

/**
 * The 4 or 16 bytes of an address literal, or `null` if it is not one.
 *
 * Deliberately strict. A parser that accepted `1.2.3.4.5`, a hostname, or an
 * octal-looking octet would let a rule match an address its author never wrote.
 *
 * Read exactly as written, on both sides of a range. This used to trim, and to
 * cut a `%eth0` zone index off before parsing, and both are repair rather than
 * reading. A zone index names an interface on one host, so an entry carrying
 * one cannot mean in a centrally compiled policy list what its author expected,
 * and cutting it off widens `fe80::1%eth0` from one address on one link to that
 * address on every link the agent can see. Refusing leaves an entry nobody
 * could have meant holding nothing, which is the answer every other unreadable
 * shape gets here. Whatever a stray space in a forwarded header needs belongs
 * where the address is resolved, not where a range is compared.
 *
 * @param {string} value
 * @returns {number[]|null}
 */
export function addressBytes(value) {
  const text = String(value ?? '');

  if (text === '' || text.includes('%')) {
    return null;
  }

  return text.includes(':') ? ipv6Bytes(text) : ipv4Bytes(text);
}

/**
 * Whether a range entry carries a space, a tab or any other character below `!`.
 *
 * One that does is not a range, on either path that reads one. The alternative
 * was to trim and accept, and the contracts settle it the other way:
 * `global_blocked_ips` is compared as written, so a padded address entry already
 * matches nothing, and one feed cannot mean two things depending on which of its
 * own lists carried the entry. Rejecting can only ever leave a range nobody can
 * have meant holding nothing, which is what every other malformed shape already
 * does here, where trimming would make this runtime start blocking on an entry
 * it had never blocked.
 *
 * @param {string} text
 * @returns {boolean}
 */
export function carriesWhitespace(text) {
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) <= 0x20) {
      return true;
    }
  }

  return false;
}

/**
 * Whether an address is inside a CIDR range.
 *
 * Both sides must be literals of the same family and the prefix length must be
 * within that family's width. Anything else is a range that holds nothing,
 * which is the only safe reading of a pattern nobody can have meant.
 *
 * @param {string} ip
 * @param {string} cidr
 * @returns {boolean}
 */
export function cidrContains(ip, cidr) {
  const text = String(cidr ?? '');
  const slash = text.indexOf('/');

  if (slash === -1 || carriesWhitespace(text)) {
    return false;
  }

  const network = addressBytes(text.slice(0, slash));
  const address = addressBytes(ip);

  if (network === null || address === null || network.length !== address.length) {
    return false;
  }

  const prefix = prefixLength(text.slice(slash + 1), network.length * 8);

  if (prefix === null) {
    return false;
  }

  const whole = prefix >> 3;

  for (let index = 0; index < whole; index += 1) {
    if (address[index] !== network[index]) {
      return false;
    }
  }

  const remainder = prefix & 7;

  if (remainder === 0) {
    return true;
  }

  const mask = (0xff << (8 - remainder)) & 0xff;

  return (address[whole] & mask) === (network[whole] & mask);
}

/**
 * A decimal prefix length within `[0, width]`, or `null`.
 *
 * Zeros in front of the digits are padding rather than another base. A prefix
 * length is a count of bits bounded by the width of its family, so `/024` has
 * one reading and it is the one its author had in mind: refusing it drops a
 * block plainly written, and honouring it widens nothing. Padding inside an
 * octet is refused instead, in `ipv4Bytes` below, because `010` is 8 to one
 * address parser and 10 to the next and that ambiguity is real. The
 * three-character cap that used to sit here honoured `/024` and refused `/0024`
 * for no reason anybody could state, so the fleet split along the cap rather
 * than along the question.
 */
export function prefixLength(text, width) {
  if (!/^\d+$/.test(text)) {
    return null;
  }

  const digits = text.replace(/^0+/, '');

  if (digits.length > 3) {
    return null;
  }

  const value = Number(digits);

  return value <= width ? value : null;
}

function ipv4Bytes(text) {
  const parts = text.split('.');

  if (parts.length !== 4) {
    return null;
  }

  const bytes = [];

  for (const part of parts) {
    // A leading zero reads as octal in some parsers and as decimal in others,
    // and the two readings of `010` differ. An address that means two things is
    // one no rule can be written against, so it is not an address here.
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }

    const value = Number(part);

    if (value > 255) {
      return null;
    }

    bytes.push(value);
  }

  return bytes;
}

function ipv6Bytes(text) {
  const halves = text.split('::');

  if (halves.length > 2) {
    return null;
  }

  let head = halves[0] === '' ? [] : halves[0].split(':');
  let tail = halves.length === 2 && halves[1] !== '' ? halves[1].split(':') : [];

  // A trailing dotted quad (`::ffff:192.0.2.1`) occupies the final two groups.
  const trailing = tail.length > 0 ? tail[tail.length - 1] : head[head.length - 1];
  let embedded = null;

  if (trailing !== undefined && trailing.includes('.')) {
    embedded = ipv4Bytes(trailing);

    if (embedded === null) {
      return null;
    }

    if (tail.length > 0) {
      tail = tail.slice(0, -1);
    } else {
      head = head.slice(0, -1);
    }
  }

  const before = groupValues(head);
  const after = groupValues(tail);

  if (before === null || after === null) {
    return null;
  }

  const missing = 8 - (before.length + after.length + (embedded === null ? 0 : 2));
  let groups;

  if (halves.length === 2) {
    // `::` stands for at least one group of zeros. Nothing left for it to
    // stand for means the address was written with too many groups.
    if (missing < 1) {
      return null;
    }

    groups = before.concat(new Array(missing).fill(0), after);
  } else {
    if (missing !== 0) {
      return null;
    }

    groups = before.concat(after);
  }

  if (embedded !== null) {
    groups = groups.concat([
      (embedded[0] << 8) | embedded[1],
      (embedded[2] << 8) | embedded[3],
    ]);
  }

  const bytes = [];

  for (const value of groups) {
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }

  return bytes;
}

function groupValues(groups) {
  const values = [];

  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) {
      return null;
    }

    values.push(Number.parseInt(group, 16));
  }

  return values;
}
