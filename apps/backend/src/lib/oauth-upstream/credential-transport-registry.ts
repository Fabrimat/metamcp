export type CredentialTransportClose = () => Promise<void>;

/** Process-local owners register both pooled and direct transports here. */
export class CredentialTransportRegistry {
  private readonly entries = new Map<
    string,
    Map<string, { close: CredentialTransportClose }>
  >();

  register(
    credentialUuid: string,
    transportId: string,
    close: CredentialTransportClose,
  ): () => void {
    const transports = this.entries.get(credentialUuid) ?? new Map();
    const entry = { close };
    transports.set(transportId, entry);
    this.entries.set(credentialUuid, transports);
    return () => {
      if (transports.get(transportId) !== entry) return;
      transports.delete(transportId);
      if (
        transports.size === 0 &&
        this.entries.get(credentialUuid) === transports
      ) {
        this.entries.delete(credentialUuid);
      }
    };
  }

  async invalidate(credentialUuid: string): Promise<void> {
    const transports = this.entries.get(credentialUuid);
    this.entries.delete(credentialUuid);
    // Schedule each callback separately: even a synchronous throw must not
    // prevent other transports from closing or escape with sensitive details.
    await Promise.allSettled(
      [...(transports?.values() ?? [])].map(({ close }) =>
        Promise.resolve().then(close),
      ),
    );
  }
}

export const credentialTransportRegistry = new CredentialTransportRegistry();
