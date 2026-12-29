package app.acloudroid.suite.reminders

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.acloudroid.suite.design.theme.SuiteTheme
import java.time.ZoneId
import java.time.Instant
import java.util.concurrent.Executors

class MainActivity:ComponentActivity() {
    private val worker=Executors.newSingleThreadExecutor()
    private var runtime:DemoRuntime?=null
    private var data by mutableStateOf<Catalog?>(null)
    private var phase by mutableStateOf(Phase.DISCONNECTED)
    private var epoch=0L
    private var closing=false
    private var destroyed=false
    private enum class Phase { DISCONNECTED, LOADING, ACTIVE, FAILED, CLEANUP, CLEANUP_PENDING }
    override fun onCreate(savedInstanceState:Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE,WindowManager.LayoutParams.FLAG_SECURE)
        // Factory is absent in offlineRelease/live; those builds are always disconnected.
        runtime=createDemoRuntime(this)
        setContent {
            SuiteTheme(applyEdgeToEdge=true) {
                Surface(Modifier.fillMaxSize()) {
                    val catalog=data
                    if(catalog!=null&&phase==Phase.ACTIVE){
                        RemindersScreen(catalog, onLogout={closeSession()})
                    }else{
                        Column(Modifier.safeDrawingPadding().padding(16.dp),verticalArrangement=Arrangement.spacedBy(14.dp)){
                            Text(stringResource(R.string.app_name),style=MaterialTheme.typography.headlineLarge)
                            Text(stringResource(when(phase){
                                Phase.LOADING->R.string.loading
                                Phase.CLEANUP->R.string.cleanup
                                Phase.CLEANUP_PENDING->R.string.cleanup_pending
                                Phase.FAILED->R.string.unavailable
                                else->if(runtime!=null)R.string.offline else R.string.disconnected
                            }))
                            if(phase==Phase.CLEANUP_PENDING){
                                Button(onClick={closeSession()}){Text(stringResource(R.string.retry_cleanup))}
                            }else if(runtime!=null&&phase in setOf(Phase.DISCONNECTED,Phase.FAILED)){
                                Button(onClick={openSession()}){Text(stringResource(R.string.open_sample))}
                            }else if(phase==Phase.LOADING){
                                Button(onClick={closeSession()}){Text(stringResource(R.string.cancel))}
                            }
                        }
                    }
                }
            }
        }
    }
    private fun openSession(){
        if(closing||phase==Phase.LOADING)return
        val session=createDemoRuntime(this)?:return
        runtime=session
        phase=Phase.LOADING
        val request=++epoch
        worker.execute{
            val loaded=try{session.open()}catch(_:Exception){null}catch(_:LinkageError){null}
            runOnUiThread{
                if(!destroyed&&epoch==request){
                    if(loaded==null){closeSession(failed=true)}else{data=loaded;phase=Phase.ACTIVE}
                }
            }
        }
    }
    private fun closeSession(failed:Boolean=false){
        ++epoch
        data=null
        if(closing)return
        val session=runtime?:return
        session.cancel()
        closing=true
        phase=Phase.CLEANUP
        worker.execute{
            val clean=try{session.cleanup()}catch(_:Exception){false}catch(_:LinkageError){false}
            runOnUiThread{
                closing=false
                if(!destroyed){
                    if(clean){ runtime=createDemoRuntime(this);phase=if(failed)Phase.FAILED else Phase.DISCONNECTED}
                    else{phase=Phase.CLEANUP_PENDING}
                }
            }
        }
    }
    override fun onStop(){
        if(phase==Phase.LOADING||phase==Phase.ACTIVE)closeSession()
        super.onStop()
    }
    override fun onDestroy(){
        if(phase==Phase.LOADING||phase==Phase.ACTIVE||phase==Phase.CLEANUP_PENDING)closeSession()
        destroyed=true
        data=null
        worker.shutdown()
        super.onDestroy()
    }
}
@Composable
private fun RemindersScreen(catalog:Catalog,onLogout:()->Unit){
    val locale=LocalConfiguration.current.locales[0]
    val now=remember{Instant.now()}
    var group by remember{mutableStateOf<String?>(null)}
    var list by remember{mutableStateOf<String?>(null)}
    var status by remember{mutableStateOf(Status.ALL)}
    var query by remember{mutableStateOf("")}
    var detail by remember{mutableStateOf<String?>(null)}
    val entries=catalog.select(group,list,status,query)
    val selected=catalog.entries.firstOrNull{it.id==detail}
    LazyColumn(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(horizontal=16.dp),
        verticalArrangement=Arrangement.spacedBy(8.dp),contentPadding=PaddingValues(vertical=12.dp)){
        item{
            Text(stringResource(R.string.app_name),style=MaterialTheme.typography.headlineLarge)
            Text(stringResource(R.string.offline))
            Button(onClick=onLogout){Text(stringResource(R.string.logout))}
        }
        if(selected!=null){
            item{
                TextButton(onClick={detail=null}){Text(stringResource(R.string.back))}
                ReminderCard(selected,catalog,locale,now)
                selected.notes?.let{Text(it)}
                selected.priority?.let{Text(stringResource(R.string.priority_value,it))}
                selected.completedAt?.let{
                    val stamp=Due.Timed(it,null).display(ZoneId.systemDefault(),locale).orEmpty()
                    Text(stringResource(R.string.completed_at,stamp))
                }
                val deadline=selected.due
                if(deadline is Due.Timed && !deadline.validSourceZone())Text(stringResource(R.string.source_zone_unsupported))
                if(selected.recurrenceUnsupported)Text(stringResource(R.string.recurrence_unsupported))
            }
        }else{
            item{OutlinedTextField(query,{query=it.take(128)},modifier=Modifier.fillMaxWidth(),singleLine=true,label={Text(stringResource(R.string.search))})}
            item{ChoiceRow(listOf(null to stringResource(R.string.all_groups))+catalog.lists.filter{it.group}.map{it.id to it.name},group){group=it;list=null}}
            item{ChoiceRow(listOf(null to stringResource(R.string.all_lists))+catalog.lists.filter{!it.group}.map{it.id to it.name},list){list=it}}
            item{
                Row(Modifier.horizontalScroll(rememberScrollState()),horizontalArrangement=Arrangement.spacedBy(8.dp)){
                    Status.entries.forEach{item->FilterChip(status==item,{status=item},label={Text(stringResource(when(item){Status.ALL->R.string.any_status;Status.OPEN->R.string.open;Status.COMPLETED->R.string.completed}))})}
                }
            }
            if(entries.isEmpty())item{Text(stringResource(R.string.empty))}
            items(entries,key={it.id}){entry->
                Card(onClick={detail=entry.id},modifier=Modifier.fillMaxWidth()){ReminderCard(entry,catalog,locale,now)}
            }
        }
    }
}
@Composable
private fun ReminderCard(entry:Entry,catalog:Catalog,locale:java.util.Locale,now:Instant){
    Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
        Text(entry.title,style=MaterialTheme.typography.titleMedium)
        Text(catalog.lists.firstOrNull{it.id==entry.list}?.name.orEmpty())
        Text(stringResource(if(entry.done)R.string.completed else R.string.open))
        if(entry.overdue(now,ZoneId.systemDefault()))Text(stringResource(R.string.overdue))
        val due=entry.due.display(ZoneId.systemDefault(),locale)
        Text(when{due==null->stringResource(R.string.no_due);entry.due is Due.AllDay->stringResource(R.string.all_day,due);else->stringResource(R.string.due_at,due)})
    }
}
@Composable
private fun ChoiceRow(values:List<Pair<String?,String>>,selected:String?,choose:(String?)->Unit){
    Row(Modifier.horizontalScroll(rememberScrollState()),horizontalArrangement=Arrangement.spacedBy(8.dp)){
        values.forEach{(id,name)->FilterChip(selected==id,{choose(id)},label={Text(name)})}
    }
}
