import { getCollection } from "astro:content";
import { toFumadocsSource } from "@fumadocs/astro/source";
import { createPress } from "@fumapress/astro/config";

export default createPress(
  toFumadocsSource(await getCollection("docs"), await getCollection("meta")),
).config({
  site: { name: "go-smbd" },
  ui: {
    layoutProps: { githubUrl: "https://github.com/nexryai/go-smbd" },
    renderPage(props) {
      return props.renderDefault({ layout: "notebook" });
    },
  },
});
