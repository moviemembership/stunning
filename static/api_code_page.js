document.getElementById("code-form").addEventListener("submit", () => {
  document.getElementById("submit-code").disabled = true;
  document.getElementById("loading").hidden = false;
});
window.addEventListener("pageshow", () => {
  document.getElementById("loading").hidden = true;
  const button = document.getElementById("submit-code");
  if (!document.querySelector(".error")?.textContent.includes("not configured")) button.disabled = false;
});
document.querySelectorAll("[data-copy]").forEach(button => {
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = "Copied!";
    } catch (_) {
      button.textContent = "Please select and copy the code above";
    }
  });
});
