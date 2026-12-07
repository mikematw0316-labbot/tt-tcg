(() => {
  'use strict';
  const form=document.getElementById('unlock-form');
  const input=document.getElementById('access-password');
  const submit=document.getElementById('unlock-button');
  const status=document.getElementById('unlock-status');
  const toggle=document.getElementById('toggle-password');
  const envelope=window.REPORT_ENVELOPE;
  const chunks=window.REPORT_CIPHERTEXT;
  let busy=false;
  const bytes=value=>{const s=atob(value),out=new Uint8Array(s.length);for(let i=0;i<s.length;i++)out[i]=s.charCodeAt(i);return out;};
  function message(text,error=false){status.textContent=text;status.dataset.kind=error?'error':'info';input.setAttribute('aria-invalid',String(error));}
  function setBusy(value){busy=value;form.setAttribute('aria-busy',String(value));input.disabled=value;submit.disabled=value;toggle.disabled=value;}
  form.addEventListener('submit',async event=>{
    event.preventDefault();if(busy||input.disabled||!input.value)return;
    setBusy(true);message('正在验证密码，请稍候…');
    let archive;
    try{
      const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(input.value),'PBKDF2',false,['deriveKey']);
      input.value='';
      const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:envelope.hash,salt:bytes(envelope.salt),iterations:envelope.iterations},material,{name:'AES-GCM',length:256},false,['decrypt']);
      archive=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(envelope.iv),additionalData:new TextEncoder().encode(envelope.aad),tagLength:128},key,bytes(chunks.join('')));
    }catch{
      setBusy(false);message('密码不正确，请重新输入。',true);input.focus();return;
    }
    message('密码正确，正在开启简报…');
    const created=[];
    try{
      const stream=new Blob([archive]).stream().pipeThrough(new DecompressionStream('gzip'));
      const bundle=JSON.parse(await new Response(stream).text());
      archive=null;
      if(bundle.format!=='tt-tcg-report-v1'||!bundle.main||!bundle.network||!Array.isArray(bundle.assets))throw new Error('Invalid encrypted report.');
      const urls=Object.create(null);
      for(const file of bundle.assets){
        if(!/^assets\/[a-z0-9._\/-]+$/i.test(file.name)||file.name.includes('..'))throw new Error('Invalid asset path.');
        const url=URL.createObjectURL(new Blob([bytes(file.data)],{type:file.type}));created.push(url);urls[file.name]=url;
      }
      const network=URL.createObjectURL(new Blob([bundle.network],{type:'text/html;charset=utf-8'}));created.push(network);urls['system-network.html']=network;
      const map=JSON.stringify(urls).replace(/</g,'\\u003c');
      const bootstrap='<script>(()=>{const urls='+map+';window.REPORT_ASSET_URL=function(path){const name=String(path).split(/[?#]/)[0].replace(/^\\.\\//,\'\');if(!urls[name])throw new Error(\'Missing report asset: \'+name);return urls[name];};})();<\/script>';
      const html=bundle.main.replace('<head>','<head>'+bootstrap);
      bundle.assets.length=0;
      window.REPORT_CIPHERTEXT=undefined;window.REPORT_ENVELOPE=undefined;
      document.open();document.write(html);document.close();
    }catch{
      for(const url of created)URL.revokeObjectURL(url);
      if(document.getElementById('unlock-form')){setBusy(false);message('简报资料无法开启，请确认已完整上传所有档案后重新整理。',true);input.focus();}
    }
  });
  toggle.addEventListener('click',()=>{const show=input.type==='password';input.type=show?'text':'password';toggle.setAttribute('aria-pressed',String(show));toggle.setAttribute('aria-label',show?'隐藏密码':'显示密码');toggle.title=show?'隐藏密码':'显示密码';input.focus();});
  input.addEventListener('input',()=>{if(status.dataset.kind==='error')message('请输入访问密码');});
  if(!window.crypto?.subtle||typeof DecompressionStream==='undefined'){message('请使用新版 Chrome、Edge 或 Safari，并通过 HTTPS 网页或本机档案开启。',true);return;}
  if(!envelope||envelope.format!=='tt-tcg-report-v1'||envelope.algorithm!=='AES-GCM'||!Array.isArray(chunks)||chunks.length!==envelope.chunks||Array.from(chunks).some(x=>typeof x!=='string')){message('简报资料尚未完整载入，请重新整理或确认档案已全部上传。',true);return;}
  setBusy(false);message('请输入访问密码');input.focus();
})();
