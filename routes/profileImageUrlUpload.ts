/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns/promises'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isSafeIp (ip: string): boolean {
  const family = net.isIP(ip)
  if (family === 0) {
    return false
  }
  if (family === 4) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return false
    }
    const [p1, p2, p3, p4] = parts
    // Loopback: 127.0.0.0/8
    if (p1 === 127) return false
    // Unspecified / local network: 0.0.0.0/8
    if (p1 === 0) return false
    // Private (RFC 1918):
    // 10.0.0.0/8
    if (p1 === 10) return false
    // 172.16.0.0/12
    if (p1 === 172 && p2 >= 16 && p2 <= 31) return false
    // 192.168.0.0/16
    if (p1 === 192 && p2 === 168) return false
    // Link-local (RFC 3927): 169.254.0.0/16
    if (p1 === 169 && p2 === 254) return false
    // Multicast (RFC 1112): 224.0.0.0/4
    if (p1 >= 224 && p1 <= 239) return false
    // Broadcast: 255.255.255.255
    if (p1 === 255 && p2 === 255 && p3 === 255 && p4 === 255) return false
    return true
  }
  if (family === 6) {
    const lowerIp = ip.toLowerCase()
    // Loopback: ::1
    if (lowerIp === '::1' || lowerIp === '0:0:0:0:0:0:0:1' || lowerIp === '::0001') return false
    // Unspecified: ::
    if (lowerIp === '::' || lowerIp === '0:0:0:0:0:0:0:0') return false

    // Check for IPv4-mapped IPv6 address, e.g., ::ffff:127.0.0.1
    if (lowerIp.includes('.')) {
      const match = lowerIp.match(/:([^:]+\.[^:]+\.[^:]+\.[^:]+)$/)
      if (match) {
        const ipv4Part = match[1]
        if (net.isIP(ipv4Part) === 4) {
          return isSafeIp(ipv4Part)
        }
      }
      return false
    }

    // Link-local: fe80::/10
    if (lowerIp.startsWith('fe80:') || lowerIp.startsWith('fe80::') || 
        /^[fF][eE][89abAB]/.test(lowerIp)) {
      return false
    }
    // Unique local address (ULA): fc00::/7 (fc00:: to fdff::)
    if (/^[fF][cdCD]/.test(lowerIp)) {
      return false
    }
    // Multicast: ff00::/8
    if (lowerIp.startsWith('ff')) {
      return false
    }
    return true
  }
  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }
    const hostname = parsedUrl.hostname
    if (!hostname) {
      return false
    }

    const addresses = await dns.lookup(hostname, { all: true })
    if (!addresses || addresses.length === 0) {
      return false
    }

    for (const addr of addresses) {
      if (!isSafeIp(addr.address)) {
        return false
      }
    }
    return true
  } catch (err) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        const safe = await isSafeUrl(url)
        if (!safe) {
          next(new Error('Blocked potential SSRF attack'))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
