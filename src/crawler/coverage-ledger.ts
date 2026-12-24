export type UrlOutcome = 'saved'|'omitted'|'failed'|'skipped'|'blocked'|'budget-stopped';
export interface UrlReceipt {
  plannedUrl: string;
  outcome: UrlOutcome;
  reason: string;
  fetched: boolean;
  httpStatus?: number;
  finalUrl?: string;
  htmlAudited?: boolean;
  staticContentVerified?: boolean;
  canonicalMatchesPage?: boolean | null;
  h1Count?: number;
  tableCount?: number;
  chargedCount?: number;
}
type Pending = Omit<UrlReceipt,'outcome'|'reason'> & {outcome?:UrlOutcome;reason?:string};
export interface CrawlCoverageReceipt {
  mode: 'website'|'url_list'|'exact_url_list';
  status: 'complete'|'partial'|'empty';
  plannedCount: number;
  discoveredCount: number;
  discoveredNotPlanned: number;
  fetchedCount: number;
  savedCount: number;
  confirmedChargedEvents: number;
  htmlAuditedCount: number;
  outcomes: Record<UrlOutcome,number>;
  urls: UrlReceipt[];
}
export class CoverageLedger {
  private readonly planned = new Map<string,Pending>();
  private readonly discovered = new Set<string>();
  constructor(private readonly mode:CrawlCoverageReceipt['mode']){}
  discover(url:string):void {this.discovered.add(url);}
  plan(url:string):void {this.discover(url);if(!this.planned.has(url))this.planned.set(url,{plannedUrl:url,fetched:false});}
  fetched(url:string,data:Omit<Partial<UrlReceipt>,'plannedUrl'|'outcome'|'reason'|'chargedCount'>):void {
    const row=this.planned.get(url);if(!row||row.outcome) return;
    Object.assign(row,data,{fetched:true});
  }
  terminal(url:string,outcome:UrlOutcome,reason:string,chargedCount?:number):void {
    const row=this.planned.get(url);if(!row||row.outcome) return;
    row.outcome=outcome;row.reason=reason;if(chargedCount!==undefined)row.chargedCount=chargedCount;
  }
  finishPending(outcome:UrlOutcome,reason:string):void {
    for(const url of this.planned.keys()) this.terminal(url,outcome,reason);
  }
  snapshot():CrawlCoverageReceipt {
    const urls=[...this.planned.values()].map(row=>{
      if(!row.outcome||!row.reason) throw new Error('Coverage receipt has a nonterminal planned URL.');
      return {...row,outcome:row.outcome,reason:row.reason} as UrlReceipt;
    });
    const outcomes:Record<UrlOutcome,number>={saved:0,omitted:0,failed:0,skipped:0,blocked:0,'budget-stopped':0};
    for(const row of urls)outcomes[row.outcome]++;
    const htmlAuditedCount=urls.filter(row=>row.outcome==='saved'&&row.htmlAudited).length;
    const complete=urls.length>0&&outcomes.saved===urls.length&&urls.every(row=>row.htmlAudited&&row.staticContentVerified!==false);
    return {mode:this.mode,status:outcomes.saved===0?'empty':complete?'complete':'partial',plannedCount:urls.length,discoveredCount:this.discovered.size,discoveredNotPlanned:[...this.discovered].filter(url=>!this.planned.has(url)).length,fetchedCount:urls.filter(row=>row.fetched).length,savedCount:outcomes.saved,confirmedChargedEvents:urls.reduce((sum,row)=>sum+(row.outcome==='saved'?row.chargedCount??0:0),0),htmlAuditedCount,outcomes,urls};
  }
}

export function literalAuditUrl(value:string):string {
  const url=new URL(value);url.hash='';return url.href;
}
