// noVNC ships no types. Only rfb.ts imports it, and it describes what it uses.
declare module '@novnc/novnc' {
  const RFB: unknown;
  export default RFB;
}
