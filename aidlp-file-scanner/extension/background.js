// The panel runs as a real extension page in a tab, not a popup, for two
// reasons: a popup is dismissed the moment you click away, which would abort a
// scan mid-flight, and the native messaging port lives on the page rather than
// in this worker — so MV3's idle timeout can never kill a scan in progress.
//
// This worker therefore does one thing: open the panel, reusing the tab if it
// is already open.

const PANEL_URL = chrome.runtime.getURL('panel.html');

chrome.action.onClicked.addListener(async () => {
    const [existing] = await chrome.tabs.query({ url: PANEL_URL });
    if (existing) {
        await chrome.tabs.update(existing.id, { active: true });
        await chrome.windows.update(existing.windowId, { focused: true });
        return;
    }
    await chrome.tabs.create({ url: PANEL_URL });
});
