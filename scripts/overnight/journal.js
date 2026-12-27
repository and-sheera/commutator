'use strict';
const byId=id=>document.getElementById(id);
function refresh(){
  const lane=byId('lane').value,result=byId('result').value,site=byId('site').value;
  const body=document.querySelector('#journal tbody');
  const fragment=document.createDocumentFragment();
  for(const row of rows){
    if((lane&&lane!==row[2])||(site&&site!==row[1]))continue;
    if(result==='errors'&&row[9]==='OK')continue;
    if(result==='unknown'&&row[4])continue;
    if(result==='mismatch'&&row[10]!=='mismatch'&&!row[12])continue;
    if(result==='checks'&&!row[11])continue;
    if(result==='stores'&&!row[13])continue;
    const tr=document.createElement('tr');
    row.slice(0,10).concat(row[13]||'—').forEach((value,i)=>{
      const td=document.createElement('td');
      td.textContent=i>=2&&i<=4?(titles[value]||'—'):value;
      if(i===9)td.className=value==='OK'?'ok':'fault';
      if(i===4&&(row[10]==='mismatch'||row[12]))td.className='fault';
      tr.append(td);
    });
    fragment.append(tr);
  }
  byId('count').textContent=fragment.childElementCount+' из '+rows.length;
  body.replaceChildren(fragment);
}
for(const id of ['lane','result','site'])byId(id).addEventListener('change',refresh);
refresh();
