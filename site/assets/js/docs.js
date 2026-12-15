// Progressive enhancement only: every page works without this file.
(() => {
  "use strict";

  // In a block that shows "$ command" and its output, copy only the commands.
  // A command that ends in "\" continues on the next line.
  const textToCopy = (text, lang) => {
    const lines = text.replace(/\n+$/, "").split("\n");
    if (!["console", "text", undefined].includes(lang) || !lines.some((l) => l.startsWith("$ "))) {
      return { text: lines.join("\n"), label: "Copy code" };
    }
    const commands = [];
    let continues = false;
    for (const line of lines) {
      if (!continues && !line.startsWith("$ ")) continue;
      commands.push(continues ? line : line.slice(2));
      continues = line.endsWith("\\");
    }
    return { text: commands.join("\n"), label: commands.length > 1 ? "Copy commands" : "Copy command" };
  };

  const icon = (name) => {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    const use = document.createElementNS(ns, "use");
    svg.setAttribute("aria-hidden", "true");
    use.setAttribute("href", `#i-${name}`);
    svg.append(use);
    return svg;
  };

  // The clipboard is only available over HTTPS and on localhost.
  if (navigator.clipboard) {
    const status = document.createElement("p");
    status.className = "hidden";
    status.setAttribute("role", "status");
    document.body.append(status);

    for (const block of document.querySelectorAll(".code")) {
      const { text, label } = textToCopy(block.querySelector("pre").textContent, block.dataset.lang);
      const button = document.createElement("button");
      button.type = "button";
      button.className = "copy";
      button.title = label;
      button.setAttribute("aria-label", label);
      button.append(icon("copy"));
      let timer;
      button.addEventListener("click", async () => {
        let done = true;
        try {
          await navigator.clipboard.writeText(text);
        } catch {
          done = false;
        }
        status.textContent = done ? "Copied" : "Copying failed";
        if (done) button.replaceChildren(icon("check"));
        clearTimeout(timer);
        timer = setTimeout(() => {
          button.replaceChildren(icon("copy"));
          status.textContent = "";
        }, 2000);
      });
      block.append(button);
    }
  }

  // Wide tables and code take keyboard focus so they can be scrolled. Drop
  // the extra tab stop where everything already fits.
  const scrollers = document.querySelectorAll(".table, .code pre");
  const update = () => {
    for (const el of scrollers) {
      if (el.scrollWidth > el.clientWidth) el.tabIndex = 0;
      else el.removeAttribute("tabindex");
    }
  };
  update();
  addEventListener("resize", update);
})();
