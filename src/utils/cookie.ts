/**
 * @module
 * Cookie utility.
 */

import { tryDecodeURIComponent } from './url'

export type Cookie = Record<string, string>
export type SignedCookie = Record<string, string | false>

type PartitionedCookieConstraint =
  | { partitioned: true; secure: true }
  | { partitioned?: boolean; secure?: boolean } // reset to default
type SecureCookieConstraint = { secure: true }
type HostCookieConstraint = { secure: true; path: '/'; domain?: undefined }

export type CookieOptions = {
  domain?: string
  expires?: Date
  httpOnly?: boolean
  maxAge?: number
  path?: string
  secure?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None' | 'strict' | 'lax' | 'none'
  partitioned?: boolean
  priority?: 'Low' | 'Medium' | 'High' | 'low' | 'medium' | 'high'
  prefix?: CookiePrefixOptions
} & PartitionedCookieConstraint
export type CookiePrefixOptions = 'host' | 'secure'

export type CookieConstraint<Name> =
  Lowercase<Name & string> extends `__secure-${string}`
    ? CookieOptions & SecureCookieConstraint
    : Lowercase<Name & string> extends `__host-${string}`
      ? CookieOptions & HostCookieConstraint
      : CookieOptions

const algorithm = { name: 'HMAC', hash: 'SHA-256' }

const getCryptoKey = async (secret: string | BufferSource): Promise<CryptoKey> => {
  const secretBuf = typeof secret === 'string' ? new TextEncoder().encode(secret) : secret
  return await crypto.subtle.importKey('raw', secretBuf, algorithm, false, ['sign', 'verify'])
}

// 0xFF never appears in UTF-8 (RFC 3629), so a signature made for a plain string, as in v4, never matches.
// A cookie name can not contain "=", so the name and the value can not be confused.
const signedData = (name: string, value: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array([0xff, ...new TextEncoder().encode(`${name}=${value}`)])

const makeSignature = async (
  name: string,
  value: string,
  secret: string | BufferSource
): Promise<string> => {
  const key = await getCryptoKey(secret)
  const signature = await crypto.subtle.sign(algorithm.name, key, signedData(name, value))
  // the returned base64 encoded signature will always be 44 characters long and end with one or two equal signs
  return btoa(String.fromCharCode(...new Uint8Array(signature)))
}

const verifySignature = async (
  base64Signature: string,
  name: string,
  value: string,
  secret: CryptoKey
): Promise<boolean> => {
  try {
    const signatureBinStr = atob(base64Signature)
    const signature = new Uint8Array(signatureBinStr.length)
    for (let i = 0, len = signatureBinStr.length; i < len; i++) {
      signature[i] = signatureBinStr.charCodeAt(i)
    }
    return await crypto.subtle.verify(algorithm, secret, signature, signedData(name, value))
  } catch {
    return false
  }
}

// all alphanumeric chars and all of _!#$%&'*.^`|~+-
// (see: https://datatracker.ietf.org/doc/html/rfc6265#section-4.1.1)
// used only when producing cookies via serialize(); parsing uses the relaxed regex below
const validCookieNameRegEx = /^[\w!#$%&'*.^`|~+-]+$/

// all ASCII chars 33-126 except 34, 59, 61, and 92 (i.e. "!" to "~" but not double quote, semicolon, equals, or backslash)
// the strict RFC 6265 token rule above is a requirement for cookie producers; when consuming
// the Cookie header we accept the names other producers emit in the wild, e.g. "paraglide:lang"
// (see: https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#section-5.6 and https://github.com/honojs/hono/issues/3189)
const isValidRelaxedCookieName = (str: string, start: number, end: number): boolean => {
  if (start >= end) {
    return false
  }
  for (let i = start; i < end; i++) {
    const code = str.charCodeAt(i)
    if (
      code < 0x21 ||
      code > 0x7e ||
      code === 0x22 ||
      code === 0x3b ||
      code === 0x3d ||
      code === 0x5c
    ) {
      return false
    }
  }
  return true
}

// all ASCII chars 32-126 except 34, 59, and 92 (i.e. space to tilde but not double quote, semicolon, or backslash)
// (see: https://datatracker.ietf.org/doc/html/rfc6265#section-4.1.1)
//
// note: the spec also prohibits comma and space, but we allow both since they are very common in the real world
// (see: https://github.com/golang/go/issues/7243)
const isValidCookieValue = (str: string, start: number, end: number): boolean => {
  for (let i = start; i < end; i++) {
    const code = str.charCodeAt(i)
    if (code < 0x20 || code > 0x7e || code === 0x22 || code === 0x3b || code === 0x5c) {
      return false
    }
  }
  return true
}

export const parse = (cookie: string, name?: string): Cookie => {
  const len = cookie.length
  if (name) {
    const nameLen = name.length
    if (!isValidRelaxedCookieName(name, 0, nameLen)) {
      return {}
    }
    let idx = cookie.indexOf(name)
    if (idx === -1) {
      // Fast-path: return immediately if the demanded-key is not in the cookie string
      return {}
    }
    while (idx !== -1) {
      let left = idx - 1
      while (left >= 0) {
        const code = cookie.charCodeAt(left)
        if (code !== 0x20 && code !== 0x09) {
          break
        }
        left--
      }
      if (left < 0 || cookie.charCodeAt(left) === 0x3b) {
        let right = idx + nameLen
        while (right < len) {
          const code = cookie.charCodeAt(right)
          if (code !== 0x20 && code !== 0x09) {
            break
          }
          right++
        }
        if (right < len && cookie.charCodeAt(right) === 0x3d) {
          let semiIndex = cookie.indexOf(';', right + 1)
          if (semiIndex === -1) {
            semiIndex = len
          }
          let valStart = right + 1
          let valEnd = semiIndex
          while (valStart < valEnd) {
            const code = cookie.charCodeAt(valStart)
            if (code !== 0x20 && code !== 0x09) {
              break
            }
            valStart++
          }
          while (valEnd > valStart) {
            const code = cookie.charCodeAt(valEnd - 1)
            if (code !== 0x20 && code !== 0x09) {
              break
            }
            valEnd--
          }
          if (
            valEnd - valStart >= 2 &&
            cookie.charCodeAt(valStart) === 0x22 &&
            cookie.charCodeAt(valEnd - 1) === 0x22
          ) {
            valStart++
            valEnd--
          }
          if (isValidCookieValue(cookie, valStart, valEnd)) {
            const parsedCookie: Cookie = Object.create(null)
            parsedCookie[name] = tryDecodeURIComponent(cookie.slice(valStart, valEnd))
            return parsedCookie
          }
          idx = cookie.indexOf(name, semiIndex + 1)
          continue
        }
      }
      idx = cookie.indexOf(name, idx + 1)
    }
    return Object.create(null)
  }

  const parsedCookie: Cookie = Object.create(null)
  let pos = 0

  while (pos < len) {
    let semiIndex = cookie.indexOf(';', pos)
    if (semiIndex === -1) {
      semiIndex = len
    }

    const eqIndex = cookie.indexOf('=', pos)
    if (eqIndex !== -1 && eqIndex < semiIndex) {
      let nameStart = pos
      let nameEnd = eqIndex
      while (nameStart < nameEnd) {
        const code = cookie.charCodeAt(nameStart)
        if (code !== 0x20 && code !== 0x09) {
          break
        }
        nameStart++
      }
      while (nameEnd > nameStart) {
        const code = cookie.charCodeAt(nameEnd - 1)
        if (code !== 0x20 && code !== 0x09) {
          break
        }
        nameEnd--
      }

      if (isValidRelaxedCookieName(cookie, nameStart, nameEnd)) {
        const cookieName = cookie.slice(nameStart, nameEnd)
        if (!(cookieName in parsedCookie)) {
          let valStart = eqIndex + 1
          let valEnd = semiIndex
          while (valStart < valEnd) {
            const code = cookie.charCodeAt(valStart)
            if (code !== 0x20 && code !== 0x09) {
              break
            }
            valStart++
          }
          while (valEnd > valStart) {
            const code = cookie.charCodeAt(valEnd - 1)
            if (code !== 0x20 && code !== 0x09) {
              break
            }
            valEnd--
          }
          if (
            valEnd - valStart >= 2 &&
            cookie.charCodeAt(valStart) === 0x22 &&
            cookie.charCodeAt(valEnd - 1) === 0x22
          ) {
            valStart++
            valEnd--
          }
          if (isValidCookieValue(cookie, valStart, valEnd)) {
            parsedCookie[cookieName] = tryDecodeURIComponent(cookie.slice(valStart, valEnd))
          }
        }
      }
    }

    pos = semiIndex + 1
  }
  return parsedCookie
}

export const parseSigned = async (
  cookie: string,
  secret: string | BufferSource,
  name?: string
): Promise<SignedCookie> => {
  const parsedCookie: SignedCookie = Object.create(null)
  const secretKey = await getCryptoKey(secret)

  for (const [key, value] of Object.entries(parse(cookie, name))) {
    const signatureStartPos = value.lastIndexOf('.')
    if (signatureStartPos < 0) {
      continue
    }

    const signedValue = value.substring(0, signatureStartPos)
    const signature = value.substring(signatureStartPos + 1)
    if (signature.length !== 44 || !signature.endsWith('=')) {
      continue
    }

    const isVerified = await verifySignature(signature, key, signedValue, secretKey)
    parsedCookie[key] = isVerified ? signedValue : false
  }

  return parsedCookie
}

const _serialize = (name: string, value: string, opt: CookieOptions = {}): string => {
  if (!validCookieNameRegEx.test(name)) {
    throw new Error('Invalid cookie name')
  }

  let cookie = `${name}=${value}`

  if (/^__secure-/i.test(name) && !opt.secure) {
    // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-4.1.3.1
    throw new Error('__Secure- Cookie must have Secure attributes')
  }

  if (/^__host-/i.test(name)) {
    // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-4.1.3.2
    if (!opt.secure) {
      throw new Error('__Host- Cookie must have Secure attributes')
    }

    if (opt.path !== '/') {
      throw new Error('__Host- Cookie must have Path attributes with "/"')
    }

    if (opt.domain) {
      throw new Error('__Host- Cookie must not have Domain attributes')
    }
  }

  for (const key of ['domain', 'path', 'sameSite', 'priority'] as (keyof CookieOptions)[]) {
    if (opt[key] && /[;\r\n]/.test(opt[key] as string)) {
      throw new Error(`${key} must not contain ";", "\\r", or "\\n"`)
    }
  }

  if (opt && typeof opt.maxAge === 'number' && opt.maxAge >= 0) {
    if (opt.maxAge > 34560000) {
      // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-5.6.2
      throw new Error(
        'Cookies Max-Age SHOULD NOT be greater than 400 days (34560000 seconds) in duration.'
      )
    }
    cookie += `; Max-Age=${opt.maxAge | 0}`
  }

  if (opt.domain && opt.prefix !== 'host') {
    cookie += `; Domain=${opt.domain}`
  }

  if (opt.path) {
    cookie += `; Path=${opt.path}`
  }

  if (opt.expires) {
    if (opt.expires.getTime() - Date.now() > 34560000_000) {
      // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-5.5
      throw new Error(
        'Cookies Expires SHOULD NOT be greater than 400 days (34560000 seconds) in the future.'
      )
    }
    cookie += `; Expires=${opt.expires.toUTCString()}`
  }

  if (opt.httpOnly) {
    cookie += '; HttpOnly'
  }

  if (opt.secure) {
    cookie += '; Secure'
  }

  if (opt.sameSite) {
    cookie += `; SameSite=${opt.sameSite.charAt(0).toUpperCase() + opt.sameSite.slice(1)}`
  }

  if (opt.priority) {
    cookie += `; Priority=${opt.priority.charAt(0).toUpperCase() + opt.priority.slice(1)}`
  }

  if (opt.partitioned) {
    // https://www.ietf.org/archive/id/draft-cutler-httpbis-partitioned-cookies-01.html#section-2.1
    if (!opt.secure) {
      throw new Error('Partitioned Cookie must have Secure attributes')
    }
    cookie += '; Partitioned'
  }

  return cookie
}

export const serialize = <Name extends string>(
  name: Name,
  value: string,
  opt?: CookieConstraint<Name>
): string => {
  value = encodeURIComponent(value)
  return _serialize(name, value, opt)
}

export const serializeSigned = async (
  name: string,
  value: string,
  secret: string | BufferSource,
  opt: CookieOptions = {}
): Promise<string> => {
  const signature = await makeSignature(name, value, secret)
  value = `${value}.${signature}`
  value = encodeURIComponent(value)
  return _serialize(name, value, opt)
}
