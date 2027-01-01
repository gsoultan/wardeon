// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Words and checks about the second factor.

/** What is wrong with the 6 digits of an app, if anything. */
export function codeProblem(value: string): string | undefined {
  return /^\d{6}$/.test(value.replace(/\s/g, '')) ? undefined : 'Type the 6 digits your app shows for Wardeon.'
}

/** What is wrong with what is either an app's digits or a recovery code. */
export function eitherProblem(value: string): string | undefined {
  const [code, letters] = [codeProblem(value), recoveryProblem(value)]
  return code && letters && 'Type the 6 digits your app shows now, or a recovery code.'
}

/** What is wrong with a recovery code, by its look only. */
export function recoveryProblem(value: string): string | undefined {
  return /^[a-z0-9]{15}$/i.test(value.replace(/[\s-]/g, '')) ? undefined : 'A recovery code looks like abcde-fghij-k2345.'
}

/** A key in groups of four, which people can type. */
export function grouped(secret: string): string {
  return secret.replace(/(.{4})(?=.)/g, '$1 ')
}

/** Recovery codes as somebody keeps them. */
export function recoveryFile(account: string, host: string, codes: readonly string[]): string {
  return [
    `Recovery codes of ${account} for Wardeon at ${host}`,
    'Each signs in once, with the password, in place of the code of the app.',
    '',
    ...codes,
    '',
  ].join('\n')
}
