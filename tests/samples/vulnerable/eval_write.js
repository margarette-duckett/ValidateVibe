const code = params.get("code");

eval(code);
eval("var x = " + userInput);
document.write(location.hash);
document.write("<p>" + userName + "</p>");
document.writeln(`<li>${comment}</li>`);