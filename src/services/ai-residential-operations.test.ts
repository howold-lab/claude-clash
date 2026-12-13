import { describe, expect, it } from 'vitest'

import { ResidentialOperations } from './ai-residential-operations'

describe('residential operations across tabs', () => {
  it('rejects duplicate actions and verification while a request is pending', () => {
    const owner = new ResidentialOperations()
    const first = owner.begin('stage')!
    expect(owner.begin('stage')).toBeNull()
    expect(owner.begin('verify')).toBeNull()
    expect(owner.isCurrent(first)).toBe(true)
    expect(owner.finish(first)).toBe(true)
    expect(owner.begin('verify')).not.toBeNull()
  })

  it('keeps emergency block authoritative when an older async result returns', () => {
    const owner = new ResidentialOperations()
    const old = owner.begin('verify')!
    const block = owner.begin('block')!
    expect(owner.isCurrent(old)).toBe(false)
    expect(owner.finish(old)).toBe(false)
    expect(owner.begin('enable')).toBeNull()
    expect(owner.begin('block')).toBeNull()
    expect(owner.isCurrent(block)).toBe(true)
    expect(owner.finish(block)).toBe(true)
  })

  it('cancels an automatic takeover when another view requests blocking', () => {
    const owner = new ResidentialOperations()
    const automatic = owner.begin('auto-takeover')!
    const block = owner.begin('block')!
    expect(owner.isCurrent(automatic)).toBe(false)
    expect(owner.isCurrent(block)).toBe(true)
    expect(owner.finish(automatic)).toBe(false)
  })

  it('does not accept a completed request after a newer operation begins', () => {
    const owner = new ResidentialOperations()
    const first = owner.begin('load')!
    owner.finish(first)
    const second = owner.begin('test')!
    expect(owner.finish(first)).toBe(false)
    expect(owner.isCurrent(second)).toBe(true)
  })
})
