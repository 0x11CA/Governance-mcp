// How a standard reference is written in every report. An unconfirmed reference carries its flag in front of the
// number, so it survives being quoted or summarised: "[unconfirmed] pci-dss 3.3.1".
import type { StandardRef } from "../types.js";

export const UNCONFIRMED = "[unconfirmed]";

export function refLabel(s: Pick<StandardRef, "standard" | "ref" | "verified">): string {
  return s.verified ? `${s.standard} ${s.ref}` : `${UNCONFIRMED} ${s.standard} ${s.ref}`;
}

export const REFS_NOTE =
  "References marked [unconfirmed] have not yet been checked against the official text: quote them as unconfirmed.";
