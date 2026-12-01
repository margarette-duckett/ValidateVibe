const out = document.getElementById("out");
const params = new URLSearchParams(location.search);

out.innerHTML = params.get("name");
out.innerHTML = "<p>Hello " + userName + "</p>";
out.innerHTML += `<li>${comment}</li>`;