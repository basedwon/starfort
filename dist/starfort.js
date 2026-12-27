/*! Starfort (MIT)
MIT License

Copyright (c) Basedwon

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
var Starfort = (function () {
	'use strict';

	function getDefaultExportFromCjs (x) {
		return x && x.__esModule && Object.prototype.hasOwnProperty.call(x, 'default') ? x['default'] : x;
	}

	var Data;
	var hasRequiredData;

	function requireData () {
		if (hasRequiredData) return Data;
		hasRequiredData = 1;
		// lib/Data.js

		function fail(code, message) {
		  return Object.assign(new Error(message || code), { code })
		}

		function copy(value, seen = new Set()) {
		  if (value === null || typeof value === 'string' ||
		    typeof value === 'boolean') return value
		  if (typeof value === 'number' && Number.isFinite(value) &&
		    !Object.is(value, -0)) return value
		  if (!value || typeof value !== 'object' || seen.has(value)) {
		    throw fail('INVALID_POLICY', 'Expected acyclic portable JSON')
		  }
		  const array = Array.isArray(value);
		  const proto = Object.getPrototypeOf(value);
		  if (proto !== (array ? Array.prototype : Object.prototype) &&
		    !(proto === null && !array)) throw fail('INVALID_POLICY')
		  const keys = Reflect.ownKeys(value);
		  if (array && keys.length !== value.length + 1) throw fail('INVALID_POLICY')
		  seen.add(value);
		  const entries = [];
		  for (const key of keys) {
		    if (array && key === 'length') continue
		    const descriptor = Object.getOwnPropertyDescriptor(value, key);
		    if (typeof key !== 'string' || !descriptor.enumerable ||
		      !Object.prototype.hasOwnProperty.call(descriptor, 'value') ||
		      (array && (!/^(0|[1-9][0-9]*)$/.test(key) ||
		        Number(key) >= value.length))) throw fail('INVALID_POLICY')
		    entries.push([key, copy(descriptor.value, seen)]);
		  }
		  seen.delete(value);
		  return array ? entries.map(([, item]) => item) : Object.fromEntries(entries)
		}

		function canonical(value) {
		  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
		  if (value && typeof value === 'object') {
		    return `{${Object.keys(value).sort().map(key =>
	      `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
		  }
		  return JSON.stringify(value)
		}

		function freeze(value) {
		  if (value && typeof value === 'object') {
		    Object.values(value).forEach(freeze);
		    Object.freeze(value);
		  }
		  return value
		}

		async function digest(domain, value, crypto = globalThis.crypto) {
		  if (!crypto?.subtle) throw fail('CRYPTO_UNAVAILABLE')
		  const bytes = new TextEncoder().encode(`starfort.${domain}.v1\n` +
		    canonical(value));
		  const result = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
		  return { bytes, ref: 'sha256:' + Array.from(result, byte =>
		    byte.toString(16).padStart(2, '0')).join('') }
		}

		Data = { copy, canonical, freeze, fail, digest };
		return Data;
	}

	var Address_1;
	var hasRequiredAddress;

	function requireAddress () {
		if (hasRequiredAddress) return Address_1;
		hasRequiredAddress = 1;
		// lib/Address.js

		const { fail } = requireData();

		const namePattern = /^[A-Za-z][A-Za-z0-9_]*$/;

		class Address {
		  static name(value) {
		    if (typeof value !== 'string' || !namePattern.test(value)) {
		      throw fail('INVALID_ADDRESS', `Invalid scope name: ${String(value)}`)
		    }
		    return value
		  }
		  static key(value) {
		    if (typeof value !== 'string' || !value.length) {
		      throw fail('INVALID_ADDRESS', 'Keys must be nonempty strings')
		    }
		    return value
		  }
		  static store(namespace, store) {
		    return `${this.name(namespace)}.${this.name(store)}`
		  }
		  static target(namespace, store, key) {
		    return `${this.store(namespace, store)}:${this.key(key)}`
		  }
		  static parse(value) {
		    if (typeof value !== 'string') {
		      throw fail('INVALID_ADDRESS', 'Address must be a string')
		    }
		    const colon = value.indexOf(':');
		    const scope = colon < 0 ? value : value.slice(0, colon);
		    const parts = scope.split('.');
		    if (parts.length !== 2) {
		      throw fail('INVALID_ADDRESS', `Invalid address: ${value}`)
		    }
		    const [namespace, store] = parts.map(part => this.name(part));
		    return { namespace, store,
		      ...(colon < 0 ? {} : { key: this.key(value.slice(colon + 1)) }) }
		  }
		}

		Address_1 = Address;
		return Address_1;
	}

	var Policy_1;
	var hasRequiredPolicy;

	function requirePolicy () {
		if (hasRequiredPolicy) return Policy_1;
		hasRequiredPolicy = 1;
		// lib/Policy.js

		// Scoped behavior donor: DBed's accepted Policy, with host data primitives.
		const Address = requireAddress();
		const { canonical, copy, fail } = requireData();

		const actions = new Set(['*', 'create', 'read', 'update', 'delete', 'set',
		  'del', 'link', 'unlink', 'define', 'revise', 'remove', 'invalidate',
		  'materialize', 'patch', 'subscribe', 'export',
		  'checkpoint', 'restore', 'truncate', 'migrate', 'upgrade',
		  'write', 'copy', 'rename', 'list', 'stat']);
		const operators = new Set(['$eq', '$ne', '$in', '$nin', '$gt', '$gte',
		  '$lt', '$lte', '$exists']);
		const own = (value, key) => value !== null && value !== undefined &&
		  Object.prototype.hasOwnProperty.call(value, key);

		function invalid(message) {
		  throw fail('INVALID_POLICY', message)
		}

		function verdict(allowed, reason = 'POLICY_DENIED') {
		  return Object.freeze({ allowed, ...(allowed ? {} : { reason }) })
		}

		function path(value) {
		  if (typeof value !== 'string' || value.split('.').length > 8 ||
		    !value.split('.').every(part => /^[A-Za-z_][A-Za-z0-9_]*$/.test(part) &&
		      !['__proto__', 'prototype', 'constructor'].includes(part))) {
		    invalid('Invalid policy data path');
		  }
		  return value.split('.')
		}

		function lookup(value, parts) {
		  for (const part of parts) {
		    if (!own(value, part)) return undefined
		    value = value[part];
		  }
		  return value
		}

		function operand(value, depth = 0) {
		  if (depth > 8) invalid('Policy operand is too deep');
		  if (typeof value === 'string') {
		    if (value.includes('${')) invalid('Executable templates are unsupported');
		    if (value.startsWith('$')) {
		      if (!value.startsWith('$actor.')) invalid('Unknown policy variable');
		      path(value.slice(7));
		    }
		  } else if (Array.isArray(value)) {
		    if (value.length > 128) invalid('Policy operand is too large');
		    value.forEach(item => operand(item, depth + 1));
		  } else if (value && typeof value === 'object') {
		    if (Object.keys(value).length > 128) invalid('Policy operand is too large');
		    for (const [key, item] of Object.entries(value)) {
		      path(key);
		      operand(item, depth + 1);
		    }
		  }
		}

		function conditions(value, depth = 0, budget = { count: 0 }) {
		  if (!value || Array.isArray(value) || typeof value !== 'object' ||
		    depth > 8 || ++budget.count > 128 || Object.keys(value).length > 128) {
		    invalid('Invalid policy conditions');
		  }
		  for (const [key, test] of Object.entries(value)) {
		    if (['$and', '$or'].includes(key)) {
		      if (!Array.isArray(test) || !test.length || test.length > 128) {
		        invalid('Expected bounded condition clauses');
		      }
		      test.forEach(item => conditions(item, depth + 1, budget));
		    } else if (key === '$not') conditions(test, depth + 1, budget);
		    else {
		      path(key);
		      if (test && !Array.isArray(test) && typeof test === 'object' &&
		        Object.keys(test).some(name => name.startsWith('$'))) {
		        if (Object.keys(test).some(name => !operators.has(name))) {
		          invalid('Unknown condition operator');
		        }
		        for (const [operator, item] of Object.entries(test)) {
		          if (['$in', '$nin'].includes(operator) &&
		            (!Array.isArray(item) || !item.length)) {
		            invalid('Membership conditions need a nonempty array');
		          }
		          if (operator === '$exists' && typeof item !== 'boolean') {
		            invalid('$exists needs a boolean');
		          }
		          operand(item);
		        }
		      } else operand(test);
		    }
		  }
		}

		function resolve(value, actor) {
		  if (typeof value === 'string' && value.startsWith('$actor.')) {
		    return lookup(actor, path(value.slice(7)))
		  }
		  if (Array.isArray(value)) return value.map(item => resolve(item, actor))
		  if (value && typeof value === 'object') {
		    return Object.fromEntries(Object.entries(value).map(([key, item]) => {
		      return [key, resolve(item, actor)]
		    }))
		  }
		  return value
		}

		function available(value, actor) {
		  if (typeof value === 'string' && value.startsWith('$actor.')) {
		    return lookup(actor, path(value.slice(7))) !== undefined
		  }
		  if (Array.isArray(value)) return value.every(item => available(item, actor))
		  if (value && typeof value === 'object') {
		    return Object.values(value).every(item => available(item, actor))
		  }
		  return true
		}

		function compare(actual, operator, expected, stringify) {
		  if (operator === '$exists') return (actual !== undefined) === expected
		  if (actual === undefined || expected === undefined) return false
		  const equal = (a, b) => a !== undefined && b !== undefined &&
		    stringify(a) === stringify(b);
		  if (operator === '$eq') return equal(actual, expected)
		  if (operator === '$ne') return !equal(actual, expected)
		  if (operator === '$in') return expected.some(item => equal(actual, item))
		  if (operator === '$nin') return !expected.some(item => equal(actual, item))
		  if (typeof actual !== typeof expected ||
		    !['number', 'string'].includes(typeof actual)) return false
		  if (operator === '$gt') return actual > expected
		  if (operator === '$gte') return actual >= expected
		  if (operator === '$lt') return actual < expected
		  return actual <= expected
		}

		function matches(value, data, actor, stringify) {
		  return Object.entries(value).every(([key, test]) => {
		    if (key === '$and') return test.every(item =>
		      matches(item, data, actor, stringify))
		    if (key === '$or') return test.some(item =>
		      matches(item, data, actor, stringify))
		    if (key === '$not') return !matches(test, data, actor, stringify)
		    const actual = lookup(data, path(key));
		    const tests = test && !Array.isArray(test) && typeof test === 'object' &&
		      Object.keys(test).some(name => name.startsWith('$'))
		      ? test : { $eq: test };
		    return Object.entries(tests).every(([op, item]) => {
		      return compare(actual, op, resolve(item, actor), stringify)
		    })
		  })
		}

		function complete(condition, data, links) {
		  return Object.entries(condition).every(([key, test]) => {
		    if (key === '$not') return complete(test, data, links)
		    if (key === '$and' || key === '$or') {
		      return test.every(item => complete(item, data, links))
		    }
		    const field = key.split('.')[0];
		    return !links.has(field) || own(data, field)
		  })
		}

		function resourcePath(value, pattern = false) {
		  const prefix = pattern && value.endsWith('/**')
		    ? value.slice(0, -3) || '/' : value;
		  if (typeof prefix !== 'string' || !prefix.startsWith('/') ||
		    /[\\\\\u0000:*]/.test(prefix) ||
		    (prefix !== '/' && prefix.split('/').slice(1).some(part =>
		      !part || part === '.' || part === '..'))) invalid('Invalid VFS path');
		  return prefix
		}

		function resourceKey(rule, key) {
		  if (rule.keys && ![rule.keys].flat().includes(key)) return false
		  if (rule.keyPrefix !== undefined && !key.startsWith(rule.keyPrefix)) {
		    return false
		  }
		  if (rule.paths) {
		    try {
		      resourcePath(key);
		    } catch (error) {
		      return false
		    }
		    if (![rule.paths].flat().some(value => {
		      const prefix = resourcePath(value, true);
		      return key === prefix || (value.endsWith('/**') &&
		        (prefix === '/' || key.startsWith(prefix + '/')))
		    })) return false
		  }
		  return true
		}

		function validPrefix(prefix, type) {
		  if (typeof prefix !== 'string') return false
		  if (type === 'kv') return true
		  if (type !== 'vfs') return false
		  try {
		    return prefix === '/' || (prefix.endsWith('/') &&
		      !!resourcePath(prefix.slice(0, -1)))
		  } catch (error) {
		    return false
		  }
		}

		function overlap(...prefixes) {
		  const longest = prefixes.reduce((a, b) => a.length > b.length ? a : b);
		  return prefixes.every(prefix => longest.startsWith(prefix))
		}

		function resourceMatches(rule, request) {
		  if (!rule.keys && rule.keyPrefix === undefined && !rule.paths) return true
		  const key = request.subject === 'database' ? undefined
		    : Address.parse(request.target).key;
		  if (key !== undefined) return resourceKey(rule, key)
		  const prefix = request.keyPrefix;
		  if (prefix === undefined) return !!rule.inverted
		  if (!rule.inverted) {
		    // A finite set of exact keys/paths cannot cover an unbounded scan. A
		    // prefix grant must cover the whole requested domain, never one row.
		    return !rule.keys && (rule.keyPrefix === undefined ||
		      prefix.startsWith(rule.keyPrefix)) && (!rule.paths ||
		      [rule.paths].flat().some(value => value.endsWith('/**') &&
		        prefix.startsWith(resourcePath(value, true) === '/' ? '/'
		          : resourcePath(value, true) + '/')))
		  }
		  if (rule.keys) return [rule.keys].flat().some(value =>
		    value.startsWith(prefix) && resourceKey(rule, value))
		  if (rule.paths) return [rule.paths].flat().some(value => {
		    const base = resourcePath(value, true);
		    const ownPrefix = rule.keyPrefix || '';
		    return (base.startsWith(prefix) && base.startsWith(ownPrefix)) ||
		      (value.endsWith('/**') && overlap(prefix, ownPrefix,
		        base === '/' ? '/' : base + '/'))
		  })
		  return overlap(prefix, rule.keyPrefix || '')
		}

		function list(value, validate) {
		  const values = Array.isArray(value) ? value : [value];
		  if (!values.length || values.length > 128 ||
		    values.some(item => typeof item !== 'string' || !validate(item)) ||
		    new Set(values).size !== values.length) invalid('Invalid rule selector');
		  return values
		}

		function primitive(fn, fallback) {
		  if (fn === undefined) fn = fallback;
		  if (typeof fn !== 'function') throw fail('INVALID_OPTIONS')
		  return value => {
		    const result = fn(value);
		    if (result && typeof result.then === 'function') {
		      Promise.resolve(result).catch(() => {});
		      throw fail('INVALID_OPTIONS', 'Host data primitives must be synchronous')
		    }
		    return result
		  }
		}

		class Policy {
		  constructor(source, options = {}) {
		    this.copy = primitive(options.copy, copy);
		    this.canonical = primitive(options.canonical, canonical);
		    this.scopes = [];
		    this.links = new Map();
		    this.types = new Map();
		    this.add(source, 'database');
		    for (const [namespace, node] of Object.entries(source.namespaces)) {
		      this.add(node, `${namespace}.*`);
		      for (const [name, store] of Object.entries(node.stores)) {
		        const subject = `${namespace}.${name}`;
		        this.types.set(subject, store.type);
		        this.links.set(subject, new Set(Object.entries(store.fields || {})
		          .filter(([, field]) => field.type === 'relation')
		          .map(([field]) => field)));
		        this.add(store, subject);
		        for (const [field, descriptor] of Object.entries(
		          (store.type === 'kv' ? store.keys : store.fields) || {},
		        )) this.add(descriptor, subject, field, store.type);
		        for (const index of store.indexes || []) {
		          if (index.access !== undefined ||
		            index.config?.access !== undefined) {
		            invalid('Index policies are unsupported');
		          }
		        }
		      }
		    }
		    this.enabled = this.scopes.length > 0;
		  }
		  add(node, scope, field = null, type = null) {
		    for (const access of [node.access, node.config?.access]) {
		      if (access === undefined) continue
		      if (!access || Array.isArray(access) || typeof access !== 'object' ||
		        Object.keys(access).length !== 1 || !Array.isArray(access.rules) ||
		        access.rules.length > 128) invalid('Expected access.rules array');
		      const rules = access.rules.map(input => {
		        if (!input || Array.isArray(input) || typeof input !== 'object' ||
		          Object.keys(input).some(key => !['action', 'subject', 'role',
		            'fields', 'conditions', 'inverted', 'keys', 'keyPrefix',
		            'paths', 'reason'].includes(key))) {
		          invalid('Unknown rule shape');
		        }
		        list(input.action, value => actions.has(value));
		        if (input.role !== undefined) list(input.role, value => !!value);
		        if (input.keys !== undefined) list(input.keys, value => !!value);
		        if (input.keyPrefix !== undefined &&
		          typeof input.keyPrefix !== 'string') invalid('Invalid key prefix');
		        if (input.paths !== undefined) list(input.paths, value => {
		          resourcePath(value, true);
		          return true
		        });
		        if (input.fields !== undefined && (!Array.isArray(input.fields) ||
		          !input.fields.length)) invalid('Expected field allowlist');
		        if (input.fields) list(input.fields, value => {
		          path(value);
		          if (value.includes('.')) invalid('Nested field selectors unsupported');
		          return !field || value === field ||
		            (type === 'kv' && value === 'value')
		        });
		        if (input.reason !== undefined &&
		          (typeof input.reason !== 'string' || !input.reason.length)) {
		          invalid('Expected public denial reason');
		        }
		        if (input.inverted !== undefined &&
		          typeof input.inverted !== 'boolean') invalid('Invalid inverted rule');
		        if (input.conditions !== undefined) conditions(input.conditions);
		        const rule = this.copy(input);
		        if (rule.subject !== undefined) {
		          const normalize = subject => {
		            if (subject === '*' || subject === 'database') return subject
		            if (!subject.includes('.') && scope !== 'database') {
		              subject = `${scope.split('.')[0]}.${subject}`;
		            }
		            const [namespace, store, extra] = subject.split('.');
		            try {
		              Address.name(namespace);
		              if (store !== '*') Address.name(store);
		            } catch (error) {
		              invalid('Invalid qualified subject');
		            }
		            if (extra !== undefined) invalid('Invalid qualified subject');
		            return subject
		          };
		          const subjects = list(rule.subject, value => !!value).map(normalize);
		          rule.subject = Array.isArray(rule.subject) ? subjects : subjects[0];
		        }
		        if (field) rule.fields = type === 'kv' ? ['value'] : [field];
		        return rule
		      });
		      this.scopes.push({ scope, field, type, rules });
		    }
		  }
		  applicable(request) {
		    const address = request.subject === 'database' ? null
		      : Address.parse(request.target);
		    return this.scopes.filter(entry => {
		      const scope = entry.scope;
		      if (scope !== 'database' && scope !== request.subject &&
		        scope !== `${address?.namespace}.*`) return false
		      if (!entry.field) return true
		      return entry.type === 'kv' ? address?.key === entry.field
		        : request.fields.includes(entry.field)
		    })
		  }
		  rules(request) {
		    return this.applicable(request).flatMap(entry => entry.rules.map(rule => {
		      return { ...this.copy(rule), subject: rule.subject || request.subject }
		    }))
		  }
		  allows(request, actor) {
		    return this.explain(request, actor).allowed
		  }
		  explain(request, actor) {
		    if (request.keyPrefix !== undefined &&
		      (!validPrefix(request.keyPrefix, this.types.get(request.subject)) ||
		        request.mode !== 'read' || request.action !== 'read' ||
		        request.target !== request.subject || request.before !== null ||
		        request.after !== null)) {
		      return verdict(false, 'INVALID_REQUEST')
		    }
		    if (request.mode === 'read' && request.action === 'read' &&
		      request.target === request.subject) {
		      for (const entry of this.scopes) {
		        if (entry.scope !== request.subject || entry.type !== 'kv' ||
		          (request.keyPrefix !== undefined &&
		            !entry.field.startsWith(request.keyPrefix))) continue
		        const point = { ...request, target:
		          `${request.subject}:${entry.field}` };
		        delete point.keyPrefix;
		        const result = this.explain(point, actor);
		        if (!result.allowed) return result
		      }
		    }
		    const entries = this.applicable(request);
		    if (!entries.length && !(this.enabled && request.subject === 'database')) {
		      return verdict(true)
		    }
		    const roles = Array.isArray(actor?.roles) ? actor.roles
		      : typeof actor?.role === 'string' ? [actor.role] : [];
		    const rows = [request.before, request.after].filter(row => row !== null);
		    const scopeRead = !rows.length && request.mode === 'read' &&
		      request.action === 'read' && request.target === request.subject;
		    const applicable = this.rules(request).filter(rule => {
		      if (![rule.action].flat().some(action => {
		        return action === '*' || action === request.action
		      })) return false
		      if (![rule.subject].flat().some(subject => subject === '*' ||
		        subject === request.subject ||
		        subject === `${request.subject.split('.')[0]}.*`)) return false
		      if (rule.role && ![rule.role].flat().some(role => roles.includes(role))) {
		        return false
		      }
		      if (!resourceMatches(rule, request)) return false
		      if (!rule.conditions || !Object.keys(rule.conditions).length) return true
		      if (!available(rule.conditions, actor)) return !!rule.inverted
		      const links = this.links.get(request.subject);
		      if (links && rows.some(row => !complete(rule.conditions, row, links))) {
		        return !!rule.inverted
		      }
		      // Unknown candidates cannot prove an ownership grant. Potential denies
		      // apply conservatively, including absent point targets, not just scans.
		      if (scopeRead || (!rows.length && request.mode === 'read')) {
		        return !!rule.inverted
		      }
		      const checks = rows.map(row =>
		        matches(rule.conditions, row, actor, this.canonical));
		      return checks.length > 0 && (rule.inverted
		        ? checks.some(Boolean) : checks.every(Boolean))
		    });
		    const fields = request.fields;
		    const deny = applicable.find(rule => rule.inverted && (!rule.fields ||
		      !fields.length || fields.some(field => rule.fields.includes(field))));
		    if (deny) return verdict(false, deny.reason)
		    const grants = applicable.filter(rule => !rule.inverted);
		    if (!fields.length) return verdict(grants.length > 0)
		    return verdict(fields.every(field => {
		      // A field-only policy protects that field, not otherwise-local columns.
		      const protectedField = entries.some(entry => !entry.field ||
		        entry.type === 'kv' || entry.field === field);
		      return !protectedField || grants.some(rule => {
		        return !rule.fields || rule.fields.includes(field)
		      })
		    }))
		  }
		}

		Policy.path = value => resourcePath(value);
		Policy.action = value => value !== '*' && actions.has(value);

		Policy_1 = Policy;
		return Policy_1;
	}

	var Models_1;
	var hasRequiredModels;

	function requireModels () {
		if (hasRequiredModels) return Models_1;
		hasRequiredModels = 1;
		// lib/Models.js

		const Address = requireAddress();
		const { copy, fail } = requireData();

		function subject(value) {
		  if (typeof value !== 'string' || !value) throw fail('INVALID_POLICY')
		  if (value === '*' || value === 'database') return value
		  const name = value.includes('.') ? value : `models.${value}`;
		  const parts = name.split('.');
		  if (parts.length === 2 && parts[1] === '*') Address.name(parts[0]);
		  else if (Address.parse(name).key !== undefined) throw fail('INVALID_POLICY')
		  return name
		}

		function rules(value, model) {
		  if (value === undefined) return undefined
		  if (value && Array.isArray(value.rules)) return value
		  if (!value || typeof value !== 'object' || Array.isArray(value)) {
		    throw fail('INVALID_POLICY', 'Expected model access actions')
		  }
		  const expanded = [];
		  for (const [action, definition] of Object.entries(value)) {
		    for (const item of Array.isArray(definition) ? definition : [definition]) {
		      let rule;
		      if (typeof item === 'boolean') rule = { inverted: !item };
		      else if (item && typeof item === 'object' && !Array.isArray(item)) {
		        rule = item;
		      } else throw fail('INVALID_POLICY', 'Invalid model rule')
		      expanded.push({ action, subject: model, ...rule });
		    }
		  }
		  return { rules: expanded }
		}

		function fields(input) {
		  if (input === undefined) return {}
		  if (input && typeof input === 'object' && !Array.isArray(input)) {
		    return Object.fromEntries(Object.entries(input).map(([key, descriptor]) => {
		      Address.name(key);
		      return [key, typeof descriptor === 'string'
		        ? { type: descriptor } : descriptor]
		    }))
		  }
		  if (!Array.isArray(input)) throw fail('INVALID_POLICY', 'Invalid fields')
		  return Object.fromEntries(input.map(item => {
		    const key = typeof item === 'string' ? item.split(':')[0] : item?.key;
		    Address.name(key);
		    return [key, { type: 'string' }]
		  }))
		}

		class Models {
		  constructor(input) {
		    if (Array.isArray(input)) input = { rules: input };
		    this.source = copy(input);
		    const source = this.source;
		    if (!source || typeof source !== 'object' || Array.isArray(source)) {
		      throw fail('INVALID_POLICY', 'Expected policy object')
		    }
		    if (!source.namespaces && ['rules', 'models', 'schema', 'prop', 'version']
		      .some(key => key in source) && Object.keys(source).some(key =>
		        !['rules', 'models', 'schema', 'prop', 'version'].includes(key))) {
		      throw fail('INVALID_POLICY', 'Unknown policy definition field')
		    }
		    if (source.version !== undefined &&
		      (!Number.isSafeInteger(source.version) || source.version < 1)) {
		      throw fail('INVALID_POLICY', 'Invalid policy version')
		    }
		    this.version = source.version || 1;
		    this.prop = { roles: 'roles', type: '_type', ...(source.prop || {}) };
		    for (const [key, value] of Object.entries(this.prop)) {
		      if (!['roles', 'type'].includes(key) || typeof value !== 'string' ||
		        !/^[A-Za-z_][A-Za-z0-9_]*$/.test(value) ||
		        ['__proto__', 'constructor', 'prototype'].includes(value)) {
		        throw fail('INVALID_POLICY', 'Invalid principal/type property')
		      }
		    }
		    if (source.namespaces) {
		      this.schema = source;
		    } else {
		      const definitions = { ...(source.schema || source.models ||
		        (source.rules || source.version || source.prop ? {} : source)) };
		      if (source.schema && source.models) {
		        for (const [name, metadata] of Object.entries(source.models)) {
		          const model = Array.isArray(metadata) ? { fields: metadata }
		            : metadata;
		          const declared = definitions[name] || {};
		          definitions[name] = { ...model, ...declared,
		            fields: { ...fields(model.fields), ...fields(declared.fields) } };
		        }
		      }
		      this.schema = { version: this.version, namespaces: Object.create(null) };
		      if (source.rules !== undefined) {
		        if (!Array.isArray(source.rules)) throw fail('INVALID_POLICY')
		        this.schema.access = { rules: source.rules.map(rule => ({ ...rule,
		          ...(rule.subject === undefined ? {} : { subject:
		            Array.isArray(rule.subject) ? rule.subject.map(subject)
		              : subject(rule.subject) }),
		        })) };
		      }
		      for (const [name, definition] of Object.entries(definitions)) {
		        const model = Array.isArray(definition) ? { fields: definition }
		          : definition;
		        const qualified = subject(name);
		        const address = Address.parse(qualified);
		        if (!model || typeof model !== 'object' || Array.isArray(model)) {
		          throw fail('INVALID_POLICY', 'Invalid model')
		        }
		        if (model.access !== undefined && Object.keys(model).some(key =>
		          !['fields', 'access', 'type', 'keys', 'config'].includes(key))) {
		          throw fail('INVALID_POLICY', 'Unknown model property')
		        }
		        const declared = fields(model.fields);
		        const access = model.access || Object.fromEntries(
		          Object.entries(model).filter(([key]) =>
		            !['fields', 'type', 'keys', 'config'].includes(key)));
		        const store = { type: model.type || 'repo', fields: declared };
		        if (model.config !== undefined) store.config = model.config;
		        if (store.type === 'kv') store.keys = fields(model.keys);
		        if (model.access !== undefined || Object.keys(access).length) {
		          store.access = rules(access, qualified);
		        }
		        const namespace = this.schema.namespaces[address.namespace] ||
		          { stores: Object.create(null) };
		        if (Object.prototype.hasOwnProperty.call(namespace.stores,
		          address.store)) throw fail('INVALID_POLICY', 'Duplicate model')
		        namespace.stores[address.store] = store;
		        this.schema.namespaces[address.namespace] = namespace;
		      }
		      // Historical rule-only definitions discover explicit subjects.
		      for (const rule of this.schema.access?.rules || []) {
		        for (const name of [rule.subject].flat()) {
		          if (!name || name === '*' || name === 'database' ||
		            name.endsWith('.*')) continue
		          const address = Address.parse(name);
		          const namespace = this.schema.namespaces[address.namespace] ||
		            { stores: Object.create(null) };
		          namespace.stores[address.store] ||= { type: 'repo', fields: {} };
		          this.schema.namespaces[address.namespace] = namespace;
		        }
		      }
		    }
		    this.models = new Map();
		    for (const [namespace, node] of Object.entries(this.schema.namespaces)) {
		      Address.name(namespace);
		      for (const [name, store] of Object.entries(node.stores)) {
		        Address.name(name);
		        if (!['repo', 'kv', 'vfs', 'view', 'series', 'vector']
		          .includes(store.type)) {
		          throw fail('INVALID_POLICY', 'Unknown model type')
		        }
		        this.models.set(`${namespace}.${name}`, { type: store.type,
		          fields: Object.keys(store.type === 'kv' ? store.keys || {}
		            : store.fields || {}) });
		      }
		    }
		  }
		}

		Models.subject = subject;

		Models_1 = Models;
		return Models_1;
	}

	var Authority_1;
	var hasRequiredAuthority;

	function requireAuthority () {
		if (hasRequiredAuthority) return Authority_1;
		hasRequiredAuthority = 1;
		// lib/Authority.js

		const { copy, canonical, freeze, fail, digest } = requireData();

		function denied(reason) {
		  return Object.freeze({ allowed: false, reason })
		}

		function frontier(value) {
		  return value && !Array.isArray(value) && typeof value === 'object' &&
		    Object.entries(value).every(([writer, sequence]) => writer.length &&
		      Number.isSafeInteger(sequence) && sequence >= 0)
		}

		class Authority {
		  static async prepare(input, options = {}) {
		    const operation = copy(input);
		    const required = ['version', 'group', 'policyRef', 'policyVersion',
		      'frontier', 'sourceRef', 'effects'];
		    if (!operation || typeof operation !== 'object' ||
		      Object.keys(operation).sort().join(',') !== required.sort().join(',') ||
		      operation.version !== 1 || typeof operation.group !== 'string' ||
		      !operation.group.length || !frontier(operation.frontier) ||
		      !/^sha256:[a-f0-9]{64}$/.test(operation.policyRef) ||
		      !/^sha256:[a-f0-9]{64}$/.test(operation.sourceRef) ||
		      !Number.isSafeInteger(operation.policyVersion) ||
		      operation.policyVersion < 1 || !Array.isArray(operation.effects) ||
		      !operation.effects.length) throw fail('INVALID_SIGNED_OPERATION')
		    const signed = await digest('operation', operation, options.crypto);
		    return Object.freeze({ operation: freeze(operation), bytes: signed.bytes,
		      operationRef: signed.ref })
		  }
		  static async verify(input, options, evaluate) {
		    try {
		      const signed = await this.prepare(input.operation, options);
		      const { operation } = signed;
		      const { verifySignature, resolvePolicy, resolveEffects } = options;
		      if (!verifySignature || !resolvePolicy || !resolveEffects) {
		        return denied('VERIFIERS_REQUIRED')
		      }
		      // No actor/role claim from the operation is accepted as identity.
		      const identity = await verifySignature({ bytes: signed.bytes,
		        operationRef: signed.operationRef, proof: input.proof });
		      if (!identity || typeof identity.id !== 'string' || !identity.id) {
		        return denied('INVALID_SIGNATURE')
		      }
		      const historical = await resolvePolicy({ operation: copy(operation),
		        identity: copy(identity), operationRef: signed.operationRef });
		      if (!historical || historical.status !== 'ordered' ||
		        historical.group !== operation.group ||
		        historical.actor?.id !== identity.id ||
		        historical.policy?.policyRef !== operation.policyRef ||
		        historical.policy?.policyVersion !== operation.policyVersion ||
		        canonical(historical.frontier) !== canonical(operation.frontier)) {
		        return denied('UNVERIFIABLE_ORDER')
		      }
		      const policy = historical.policy;
		      const actor = copy(historical.actor);
		      const source = await resolveEffects({ operation: copy(operation),
		        identity: copy(identity), operationRef: signed.operationRef });
		      const effects = source ? copy(source.effects) : null;
		      if (!source || source.sourceRef !== operation.sourceRef ||
		        source.group !== operation.group ||
		        source.policyRef !== operation.policyRef ||
		        source.policyVersion !== operation.policyVersion ||
		        canonical(source.frontier) !== canonical(operation.frontier) ||
		        canonical(effects) !== canonical(operation.effects)) {
		        return denied('UNVERIFIABLE_EFFECTS')
		      }
		      const result = await evaluate({ policy, actor, effects });
		      return Object.freeze({ ...result, operationRef: signed.operationRef })
		    } catch (error) {
		      return denied('UNVERIFIABLE_OPERATION')
		    }
		  }
		}

		Authority_1 = Authority;
		return Authority_1;
	}

	var Starfort_1;
	var hasRequiredStarfort;

	function requireStarfort () {
		if (hasRequiredStarfort) return Starfort_1;
		hasRequiredStarfort = 1;
		// lib/Starfort.js

		const Policy = requirePolicy();
		const Models = requireModels();
		const Address = requireAddress();
		const Authority = requireAuthority();
		const { copy, freeze, fail, digest } = requireData();

		const states = new WeakMap();
		const principals = new WeakMap();

		function decision(fort, allowed, reason) {
		  return Object.freeze({ allowed, ...(allowed ? {} : { reason }),
		    policyVersion: fort.policyVersion, policyRef: fort.policyRef })
		}

		function issue(fort, actor) {
		  if (!actor) return null
		  const state = states.get(fort);
		  const principal = copy(actor);
		  if (typeof principal !== 'object' || Array.isArray(principal)) {
		    throw fail('INVALID_PRINCIPAL')
		  }
		  const property = [state.models.prop.roles, 'roles', 'role'].find(key =>
		    Object.prototype.hasOwnProperty.call(principal, key));
		  principal.roles = property === undefined ? [] : principal[property];
		  if (typeof principal.roles === 'string') principal.roles = [principal.roles];
		  if (!Array.isArray(principal.roles) ||
		    principal.roles.some(role => typeof role !== 'string' || !role)) {
		    throw fail('INVALID_PRINCIPAL')
		  }
		  const token = Object.freeze({});
		  principals.set(token, { fort, actor: freeze(principal) });
		  return token
		}

		function requestOf(state, input) {
		  const { copy, canonical } = state.data;
		  const request = copy(input);
		  if (!Policy.action(request.action)) throw fail('INVALID_REQUEST')
		  const subject = Models.subject(request.subject ||
		    request.target?.split(':')[0] || '');
		  const model = state.models.models.get(subject);
		  if (subject !== 'database' && !model) throw fail('UNKNOWN_SUBJECT')
		  let target = request.target;
		  if (target) {
		    const colon = target.indexOf(':');
		    const scope = Models.subject(colon < 0 ? target : target.slice(0, colon));
		    target = scope + (colon < 0 ? '' : target.slice(colon));
		    if (scope !== subject) throw fail('INVALID_REQUEST')
		  } else {
		    const key = request.path === undefined ? request.key : request.path;
		    target = subject + (key === undefined ? '' : ':' + Address.key(key));
		  }
		  if (subject !== 'database') {
		    const address = Address.parse(target);
		    for (const supplied of [request.key, request.path]) {
		      if (supplied !== undefined && supplied !== address.key) {
		        throw fail('INVALID_REQUEST')
		      }
		    }
		    if (model.type === 'vfs' && address.key !== undefined) {
		      Policy.path(address.key);
		    }
		  }
		  const before = request.before === undefined ? null : request.before;
		  const after = request.after === undefined ? null : request.after;
		  if (request.fields !== undefined && !Array.isArray(request.fields)) {
		    throw fail('INVALID_REQUEST')
		  }
		  const fields = new Set(request.fields || []);
		  if ([...fields].some(field => typeof field !== 'string' || !field)) {
		    throw fail('INVALID_REQUEST')
		  }
		  const mutation = !['read', 'subscribe', 'list', 'stat', 'export']
		    .includes(request.action);
		  if (mutation || request.fields === undefined) {
		    if (model?.type === 'kv') fields.add('value');
		    else if (model && before === null && after === null &&
		      request.fields === undefined) {
		      model.fields.forEach(field => fields.add(field));
		    } else {
		      for (const field of new Set([...Object.keys(before || {}),
		        ...Object.keys(after || {})])) {
		        if (!mutation || canonical(before?.[field]) !==
		          canonical(after?.[field])) fields.add(field);
		      }
		    }
		  }
		  if (model && model.type !== 'kv' && [...fields].some(field =>
		    !model.fields.includes(field))) throw fail('UNKNOWN_FIELD')
		  const mode = mutation ? 'write' : 'read';
		  if (request.mode !== undefined && request.mode !== mode) {
		    throw fail('INVALID_REQUEST')
		  }
		  return { ...request, subject, target, before, after,
		    fields: [...fields], mode,
		  }
		}

		class Starfort {
		  constructor(source, options = {}) {
		    let models;
		    let policy;
		    try {
		      models = new Models(source);
		      policy = new Policy(models.schema, options);
		    } catch (error) {
		      if (['INVALID_POLICY', 'INVALID_OPTIONS'].includes(error.code)) {
		        throw error
		      }
		      throw fail('INVALID_POLICY', 'Invalid model source')
		    }
		    // Historical field discovery from explicit and model-level rules.
		    for (const entry of policy.scopes) {
		      for (const rule of entry.rules) {
		        for (const name of [rule.subject || entry.scope].flat()) {
		          const model = models.models.get(name);
		          if (model) model.fields = [...new Set([...model.fields,
		            ...[rule.fields || []].flat().filter(field => field !== '*')])];
		        }
		      }
		    }
		    for (const name of ['resolve', 'verifySignature', 'resolvePolicy',
		      'resolveEffects', 'decodeEffects']) {
		      if (options[name] !== undefined && typeof options[name] !== 'function') {
		        throw fail('INVALID_OPTIONS')
		      }
		    }
		    states.set(this, { models, policy, options: { ...options },
		      data: { copy: policy.copy, canonical: policy.canonical } });
		    Object.defineProperty(this, 'policyVersion', { value: models.version,
		      enumerable: true });
		  }
		  static async compile(source, options = {}) {
		    const fort = new this(source, options);
		    await fort.ready();
		    return fort
		  }
		  static operation(input, options = {}) {
		    return Authority.prepare(input, options)
		  }
		  static compileScopes(source, options = {}) {
		    // Host adapter seam: Authorization owns resolving trusted principals.
		    return new Policy(source, options)
		  }
		  async ready() {
		    const state = states.get(this);
		    if (!state.ready) state.ready = digest('policy', state.models.source,
		      state.options.crypto).then(identity => {
		      Object.defineProperty(this, 'policyRef', { value: identity.ref,
		        enumerable: true });
		      return Object.freeze(this)
		    });
		    return state.ready
		  }
		  export() {
		    return copy(states.get(this).models.source)
		  }
		  async principal(context) {
		    const { options } = states.get(this);
		    await this.ready();
		    if (!options.resolve) return null
		    try {
		      return issue(this, await options.resolve(context))
		    } catch (error) {
		      return null
		    }
		  }
		  revoke(principal) {
		    if (principals.get(principal)?.fort !== this) return false
		    return principals.delete(principal)
		  }
		  check(input, principal = null) {
		    const state = states.get(this);
		    if (!this.policyRef) return decision(this, false, 'POLICY_NOT_READY')
		    const authenticated = principals.get(principal);
		    if (state.policy.enabled && authenticated?.fort !== this) {
		      return decision(this, false, 'UNTRUSTED_PRINCIPAL')
		    }
		    try {
		      const request = requestOf(state, input);
		      const result = state.policy.explain(request, authenticated?.actor || null);
		      return decision(this, result.allowed, result.reason)
		    } catch (error) {
		      return decision(this, false, 'INVALID_REQUEST')
		    }
		  }
		  checkAll(effects, principal = null) {
		    if (!Array.isArray(effects) || !effects.length) {
		      return decision(this, false, 'INVALID_EFFECTS')
		    }
		    for (const effect of effects) {
		      const result = this.check(effect, principal);
		      if (!result.allowed) return result
		    }
		    return decision(this, true)
		  }
		  can(request, principal) {
		    return this.check(request, principal).allowed
		  }
		  cannot(request, principal) {
		    const result = this.check(request, principal);
		    return result.allowed ? 0 : result.reason
		  }
		  async for(context) {
		    return new Ability(this, await this.principal(context))
		  }
		  async verifySigned(input) {
		    await this.ready();
		    const state = states.get(this);
		    return Authority.verify(input, state.options, async evidence => {
		      const { policy, actor, effects } = evidence;
		      if (!states.has(policy)) return decision(this, false, 'UNKNOWN_POLICY')
		      await policy.ready();
		      const decoded = state.options.decodeEffects
		        ? await state.options.decodeEffects(copy(effects)) : effects;
		      if (!Array.isArray(decoded) || decoded.length !== effects.length) {
		        return decision(policy, false, 'INVALID_EFFECTS')
		      }
		      return policy.checkAll(decoded, issue(policy, actor))
		    })
		  }
		}

		class Ability {
		  constructor(fort, principal) {
		    this.fort = fort;
		    this.principal = principal;
		  }
		  can(action, subject, field) {
		    if (typeof action !== 'string' || !action) {
		      throw fail('INVALID_REQUEST', 'Missing action')
		    }
		    if (arguments.length === 1) {
		      this.action = action;
		      return this
		    }
		    return this.fort.check(this.request(action, subject, field),
		      this.principal).allowed
		  }
		  request(action, subject, field) {
		    const state = states.get(this.fort);
		    const object = subject && typeof subject === 'object';
		    const data = object ? state.data.copy(subject) : null;
		    const name = object ? data[state.models.prop.type] : subject;
		    if (object) delete data[state.models.prop.type];
		    return { action, subject: name,
		      ...(object ? { before: data, after: data } : {}),
		      ...(field === undefined ? {} : { fields: [field] }) }
		  }
		  on(subject) {
		    this.subject = subject;
		    return this
		  }
		  access(field) {
		    if (!this.action || !this.subject) {
		      throw fail('INVALID_REQUEST', 'Missing action or subject')
		    }
		    return this.can(this.action, this.subject, field)
		  }
		  fields() {
		    if (!this.action || !this.subject) {
		      throw fail('INVALID_REQUEST', 'Missing action or subject')
		    }
		    const state = states.get(this.fort);
		    const subject = typeof this.subject === 'object'
		      ? state.data.copy(this.subject)[state.models.prop.type] : this.subject;
		    const model = state.models.models.get(Models.subject(subject));
		    return (model?.fields || []).filter(field => this.access(field))
		  }
		  cannot(action, subject, field) {
		    return this.fort.cannot(this.request(action, subject, field),
		      this.principal)
		  }
		  has(roles) {
		    const actor = principals.get(this.principal)?.actor;
		    const requested = [roles].flat();
		    return !!requested.length && requested.every(role =>
		      actor?.roles.includes(role))
		  }
		}

		Starfort_1 = Starfort;
		return Starfort_1;
	}

	var StarfortExports = requireStarfort();
	var Starfort = /*@__PURE__*/getDefaultExportFromCjs(StarfortExports);

	return Starfort;

})();
