// The operation owner survives tab changes; emergency block supersedes stale replies.
export class ResidentialOperations {
  private serial = 0
  private active: { id: number; kind: string } | null = null

  begin(kind: string): number | null {
    if (this.active && (kind !== 'block' || this.active.kind === 'block')) return null
    const id = ++this.serial
    this.active = { id, kind }
    return id
  }

  isCurrent(id: number): boolean {
    return this.active?.id === id
  }

  finish(id: number): boolean {
    if (!this.isCurrent(id)) return false
    this.active = null
    return true
  }
}

export const residentialOperations = new ResidentialOperations()
