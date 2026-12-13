// Renders the spec this server embeds. Kept out of index.html so the page
// needs no inline script.
window.ui = SwaggerUIBundle({
  url: "/openapi.yaml",
  dom_id: "#swagger-ui",
  deepLinking: true,
  // Tokens typed into "Authorize" stay in memory only, never in localStorage.
  persistAuthorization: false,
});
