import http from "node:http";
const key = process.env.FREELLMAPI_KEY;
if (!key) throw new Error("Set FREELLMAPI_KEY before starting.");
const base = (process.env.FREELLMAPI_BASE_URL || "https://freellmapi-studio.prod.page/v1").replace(/\/$/, "");
const tools = [
  {name:"list_models",description:"List available models.",inputSchema:{type:"object",properties:{}}},
  {name:"chat",description:"Send a message to a model.",inputSchema:{type:"object",properties:{model:{type:"string"},message:{type:"string"}},required:["model","message"]}}
];
async function api(path, body) {
  const r = await fetch(base+path,{method:body?"POST":"GET",headers:{Authorization:"Bearer "+key,"Content-Type":"application/json"},...(body?{body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(120000)});
  if (!r.ok) throw new Error("Upstream HTTP "+r.status);
  return r.json();
}
async function dispatch(m) {
  switch(m.method) {
    case "initialize": return {protocolVersion:["2025-11-25","2025-06-18","2025-03-26"].includes(m.params?.protocolVersion)?m.params.protocolVersion:"2025-06-18",capabilities:{tools:{}},serverInfo:{name:"freellmapi-lite",version:"1.0.0"}};
    case "ping": return {};
    case "tools/list": return {tools};
    case "tools/call": {
      const {name,arguments:a={}}=m.params || {};
      try {
        let data;
        if(name==="list_models") data=await api("/models");
        else if(name==="chat" && typeof a.model==="string" && typeof a.message==="string") {
          data=await api("/chat/completions",{model:a.model,messages:[{role:"user",content:a.message}],stream:false});
          data=data.choices?.[0]?.message?.content ?? data;
        } else throw new Error("Unknown tool or invalid arguments");
        return {content:[{type:"text",text:typeof data==="string"?data:JSON.stringify(data)}]};
      } catch(e) {return {isError:true,content:[{type:"text",text:e.message}]};}
    }
    default: throw new Error("Method not found");
  }
}
http.createServer(async(req,res)=>{
  if(req.url!=="/mcp" || req.method!=="POST") {res.writeHead(405);res.end();return;}
  let body="";
  try {
    for await(const chunk of req) {body+=chunk;if(body.length>1048576){res.writeHead(413);res.end();return;}}
    const m=JSON.parse(body);
    if(m.id===undefined){res.writeHead(202);res.end();return;}
    let reply;
    try {reply={jsonrpc:"2.0",id:m.id,result:await dispatch(m)};}
    catch {reply={jsonrpc:"2.0",id:m.id,error:{code:-32601,message:"Method not found"}};}
    res.writeHead(200,{"Content-Type":"application/json"});res.end(JSON.stringify(reply));
  } catch {res.writeHead(400);res.end();}
}).listen(Number(process.env.PORT||8787),"0.0.0.0",()=>console.log("MCP ready"));

