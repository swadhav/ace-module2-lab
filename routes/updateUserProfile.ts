/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import config from 'config'

function isSafeExpression (code: string | undefined): boolean {
  if (!code) return false
  const stripped = code.replace(/(['"`])(?:(?!\1)[^\\]|\\.)*?\1/g, '')

  const dangerousPatterns = [
    /\(/, /\)/,              // Parentheses (function calls)
    /\./,                    // Dot (property access)
    /\[/, /\]/,              // Brackets (property access / arrays)
    /\bprocess\b/i,
    /\brequire\b/i,
    /\bglobal\b/i,
    /\bwindow\b/i,
    /\bdocument\b/i,
    /\bconstructor\b/i,
    /\bprototype\b/i,
    /\b__proto__\b/i,
    /\bFunction\b/i,
    /\beval\b/i,
    /\bexec\b/i,
    /\bspawn\b/i,
    /\bimport\b/i,
    /\bmodule\b/i,
    /\bfs\b/i,
    /\bos\b/i,
    /\bchild_process\b/i,
    /\bmainModule\b/i
  ]

  for (const pattern of dangerousPatterns) {
    if (pattern.test(stripped)) {
      return false
    }
  }
  return true
}

export function updateUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)

    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    try {
      const user = await UserModel.findByPk(loggedInUser.data.id)
      if (!user) {
        next(new Error('User not found'))
        return
      }

      if (req.body.username?.match(/#{(.*)}/) !== null) {
        const code = req.body.username?.substring(2, req.body.username.length - 1)
        if (!isSafeExpression(code)) {
          next(new Error('Blocked illegal activity'))
          return
        }
      }

      challengeUtils.solveIf(challenges.csrfChallenge, () => {
        const url = config.get<string>('challenges.overwriteUrlForCsrfChallenge')
        return ((req.headers.origin?.includes('://' + url.replace(/^https?:\/\//, ''))) ??
          (req.headers.referer?.includes('://' + url.replace(/^https?:\/\//, '')))) &&
          req.body.username !== user.username
      })

      const savedUser = await user.update({ username: req.body.username })
      const userWithStatus = utils.queryResultToJson(savedUser)
      const updatedToken = security.authorize(userWithStatus)
      security.authenticatedUsers.put(updatedToken, userWithStatus)
      res.cookie('token', updatedToken)
      res.location(process.env.BASE_PATH + '/profile')
      res.redirect(process.env.BASE_PATH + '/profile')
    } catch (error) {
      next(error)
    }
  }
}
