// The web facet: the switches in Settings.

import { defineFacet, Translations } from "@earendil-works/pi-roam/v1";
import { CheckRow, ForumIcon } from "@earendil-works/pi-roam/v1/web";
import { switchesPage } from "@earendil-works/pi-roam/v1/web/harness";
import { LAYR0_SWITCHES, Layr0ToolsKind } from "./contract.ts";
import { messages } from "./messages.ts";

export default defineFacet((_host, self) => {
	self.contribute(Translations, messages.translations);
	switchesPage(self, Layr0ToolsKind, {
		makeRow: CheckRow,
		title: messages.message("title"),
		icon: ForumIcon,
		switches: LAYR0_SWITCHES,
		note: messages.message("note"),
		hiddenLine: messages.message("hidden"),
		labels: {
			status: { label: messages.message("status") },
			send: { label: messages.message("send"), line: messages.message("sendLine") },
			receive: { label: messages.message("receive"), line: messages.message("receiveLine") },
			peers: { label: messages.message("peers") },
			search: { label: messages.message("search") },
		},
	});
});
