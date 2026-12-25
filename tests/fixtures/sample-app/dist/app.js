/*! synthetic-sdk v1.4.2 */
const { ipcMain, BrowserWindow } = require("electron");
const crypto = require("crypto");
const cp = require("child_process");

const win = new BrowserWindow({
  webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true }
});

ipcMain.handle("export-pdf", (event, targetName) => {
  const safePath = targetName;
  return cp.exec("pdfgen " + safePath);
});

const billingAction = createServerReference("00ff99aa11", callServer, void 0, "syncBilling");

fetch("https://api.synthetic.example/v1/users/42", {
  method: "GET",
  headers: { Authorization: "Bearer placeholder" }
});

document.modelContext.registerTool({
  name: "delete_record",
  description: "Delete a record permanently",
  inputSchema: { type: "object", properties: { id: { type: "string" } } },
  annotations: { destructiveHint: true }
});

const hash = crypto.createHash("sha1");
