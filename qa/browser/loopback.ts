// No hosted defaults. Import this in the specs too, in case a different config is selected.
export const site = "http://127.0.0.1:18411";
export const api = "http://127.0.0.1:18645";
if (process.env.KACHD_E2E_DISPOSABLE !== "1" || process.env.BASE_URL !== site ||
    process.env.KACHD_E2E_API_ORIGIN !== api) {
  throw new Error("Use the disposable kachd-server QA runner with its loopback web and API ports.");
}
