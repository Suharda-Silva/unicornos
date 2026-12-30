export function renderPrincipals(body, principals) {
  body.replaceChildren();
  const clients = Array.isArray(principals) ? principals : [];
  if (clients.length === 0) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 3;
    cell.className = "empty";
    cell.textContent = "No connected clients reported.";
    row.append(cell);
    body.append(row);
    return;
  }

  for (const principal of clients) {
    const row = document.createElement("tr");
    for (const value of [
      principal?.id ?? "unknown",
      principal?.role ?? "unknown",
      principal?.connectedAt ?? "unknown",
    ]) {
      const cell = document.createElement("td");
      cell.textContent = String(value);
      row.append(cell);
    }
    body.append(row);
  }
}
