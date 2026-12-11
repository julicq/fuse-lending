// Starts Swagger UI on this server's own API description.
window.ui = SwaggerUIBundle({
  url: '/api/openapi.json',
  dom_id: '#swagger-ui',
  deepLinking: true,
  // The admin token typed into "Authorize" stays in this tab's memory only.
  persistAuthorization: false,
  tryItOutEnabled: true,
});
