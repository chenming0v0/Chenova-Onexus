// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync,mkdirSync,writeFileSync } from "node:fs";
import { createRequire } from "node:module";
const require=createRequire(import.meta.url);
const Ajv2020=require("ajv/dist/2020").default;
const addFormats=require("ajv-formats").default;
const standaloneCode=require("ajv/dist/standalone").default;
const contract=JSON.parse(readFileSync(new URL("../src/contract.json",import.meta.url),"utf8"));
const openapiYaml=readFileSync(new URL("../../openapi.yaml",import.meta.url),"utf8");
writeFileSync(new URL("../src/openapi.ts",import.meta.url),`// SPDX-License-Identifier: AGPL-3.0-only\n// CI 从唯一正式契约生成；勿手动编辑。\nexport const openapiYaml=${JSON.stringify(openapiYaml)};\n`);
const ajv=new Ajv2020({strict:false,allErrors:true,code:{source:true,esm:true}});
addFormats(ajv);ajv.addFormat("password",true);ajv.addFormat("int64",true);
const root="https://onexus.test/contract";
ajv.addSchema({$id:root,components:contract.components});
const exports=Object.fromEntries(Object.keys(contract.components.schemas).map(name=>[name,`${root}#/components/schemas/${name}`]));
let code=standaloneCode(ajv,exports);
// 将生成器的静态 CommonJS 依赖转为显式 ESM 引入，供 Vite/workerd 打包。
const dependencies=new Map();
code=code.replace(/require\("([^"\n]+)"\)/g,(_,name)=>{
  if(!dependencies.has(name))dependencies.set(name,`dependency${dependencies.size}`);
  return dependencies.get(name);
});
const imports=[...dependencies].map(([name,alias])=>`import * as ${alias}Module from ${JSON.stringify(name.endsWith(".js")?name:name+".js")};\nconst ${alias}=${alias}Module.default?.__esModule?${alias}Module.default:${alias}Module;`).join("\n");
const directory=new URL("../test/generated/",import.meta.url);mkdirSync(directory,{recursive:true});
writeFileSync(new URL("validators.ts",directory),`// @ts-nocheck\n// SPDX-License-Identifier: AGPL-3.0-only\n// 云端从正式契约生成，不手工修改。\n${imports}\n${code}\n`);
