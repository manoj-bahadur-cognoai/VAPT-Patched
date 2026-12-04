// var (not let): theme3.js closes/uses this socket across files after packing
var easychat_chat_socket = null;
var response_str = "";
var end_of_line_blinker_html = `<span id="cursor"><svg width="6" height="24" viewBox="0 0 3 77" fill="none" xmlns="http://www.w3.org/2000/svg">
<line x1="1.5" y1="76.4803" x2="1.5" y2="0.480286" stroke="black" stroke-width="2"/>
</svg>
</span>`;

function create_easychatapp_socket(user_id, is_gpt_query=false) {
    if (easychat_chat_socket == null) {
        easychat_chat_socket =
        window.location.protocol == "http:" ? "ws://" : "wss://";
        easychat_chat_socket +=
        window.location.host + "/ws/" + user_id + "/customer/";
        easychat_chat_socket = new WebSocket(easychat_chat_socket);

        if (is_gpt_query){
            easychat_chat_socket.onmessage = easychat_socket_onmessage_handler;
        } else{
            easychat_chat_socket.onmessage = send_message_to_easychatapp_customer_socket;
        }
        easychat_chat_socket.onopen = open_easychatapp_socket;
        easychat_chat_socket.onclose = close_easychatapp_socket;
        easychat_chat_socket.onerror = onerror_easychatapp_socket;
    }
}

function easychat_socket_onmessage_handler(event) {
    let data = event.data;
    data = JSON.parse(data)
    let latest_message_bubble = null;
    if (data.type == "system_message") {
        let received_message = data.text_response.replace('\n', '<br>');
        received_message = received_message.replace(new RegExp('\r?<table', 'g'), '<table class="easychat-bot-table" style="width:100%"');
        response_str += received_message;
        
        if (!IS_STREAM_MESSAGE_APPENDED) {
            clear_dealy_message_time_out();
            IS_STREAM_MESSAGE_APPENDED = true;
            received_message = received_message.replaceAll('</', ' ').replaceAll('<', ' ').replaceAll('>', ' ').replaceAll('table class="easychat-bot-table" style="width:100%"', ' ')
            append_bot_text_response(received_message, return_time(), false, {"is_external_query_response": true});
        } else {
            latest_message_bubble = document.getElementsByClassName("easychat-show-less-text")[document.getElementsByClassName("easychat-show-less-text").length - 1]
            inner_html_text = latest_message_bubble.innerHTML + received_message
            latest_message_bubble.innerHTML = inner_html_text.replaceAll('</', ' ').replaceAll('<', ' ').replaceAll('>', ' ').replaceAll('table class="easychat-bot-table" style="width:100%"', ' ')
        }
     
        if(data.stream_ended) {
            IS_STREAM_MESSAGE_APPENDED = false;
            latest_message_bubble = document.getElementsByClassName("easychat-show-less-text")[document.getElementsByClassName("easychat-show-less-text").length - 1];
            try {
                latest_message_bubble.parentElement.parentElement.parentElement.remove();
            } catch (error) {
                console.error(error);
            }
            append_bot_text_response(response_str, return_time(), false, {"is_external_query_response": true});
            response_str = "";
            latest_message_bubble = document.getElementsByClassName("easychat-show-less-text")[document.getElementsByClassName("easychat-show-less-text").length - 1];
            latest_message_bubble.classList.remove("easychat-external-search-blinker-div");
            hide_bot_typing_loader();
        }
        scroll_to_bottom();
    }
}

exomind_user_message = "";

function send_message_to_easychatapp_customer_socket(e) {
    let data = e.data;
    data = JSON.parse(data)
    console.log("Data:", data); 
    if (external_query_response_timeout) {
        clearTimeout(external_query_response_timeout);
    }

    var latest_message_bubble = null

    data.response.text_response.text = data.response.text_response.text.replace(new RegExp('\r?<table', 'g'), '<table class="easychat-bot-table" style="width:100%"');

    // Removing <br> tags coming at the end of exomind response stream on table related tags
    data.response.text_response.text = data.response.text_response.text.replaceAll("<table><br>", "<table>");
    data.response.text_response.text = data.response.text_response.text.replaceAll("<tr><br>", "<tr>");
    data.response.text_response.text = data.response.text_response.text.replaceAll("</th><br>", "</th>");
    data.response.text_response.text = data.response.text_response.text.replaceAll(" </tr><br>", "</tr>");
    data.response.text_response.text = data.response.text_response.text.replaceAll("</td><br>", "</td>");

    if (!is_external_query_search_bubble_added) {
        exomind_user_message = data.response.text_response.text;
        clear_dealy_message_time_out();
        is_external_query_search_bubble_added = true;
        append_bot_text_response(data.response.text_response.text, return_time(), false, {"is_external_query_response": true});
    } else {
        latest_message_bubble = document.getElementsByClassName("easychat-show-less-text")[document.getElementsByClassName("easychat-show-less-text").length - 1]
        exomind_user_message += data.response.text_response.text;
        latest_message_bubble.innerHTML = exomind_user_message;
    }

    if (data.is_final) {
        let exomind_sources = data.response.exomind_sources

        if(data.response.is_exomind_generated == true){
            var generated_via_divs = document.getElementsByClassName("generated-exomind-text");
            var last_generated_via_div = generated_via_divs[generated_via_divs.length - 1];
            last_generated_via_div.style.display = 'flex';        
            var view_more_wrapper_div = document.getElementsByClassName("view_more_wrapper")
            var last_view_more_wrapper_div = view_more_wrapper_div[view_more_wrapper_div.length - 1];
            last_view_more_wrapper_div.style.marginBottom = '24px';

        }
        
        if(exomind_sources && exomind_sources.length > 0 ){
            append_bot_response_slider_exomind_sources(exomind_sources)
        }

        latest_message_bubble = document.getElementsByClassName("easychat-show-less-text")[document.getElementsByClassName("easychat-show-less-text").length - 1];
        latest_message_bubble.classList.remove("easychat-external-search-blinker-div");
        hide_bot_typing_loader();
        is_external_query_search_bubble_added = false;

        // Currently this is hard coded for external query response
        append_feedback_btns(data.message_id);

        if (document.getElementById("feedback_modal")) {
            if (document.getElementById("feedback_modal").style.display != "block") {
                    enable_footer();
                    enable_sticky_div();
                    focus_user_input();
                }
        } else {
            enable_footer();
            enable_sticky_div();
            focus_user_input();
        }
        enable_user_input();
        easychat_chat_socket.close();
    }
    scroll_to_bottom();
}

function open_easychatapp_socket() {
    console.log("EasyChatApp socket Connection established.");
}

function close_easychatapp_socket() {
    if (easychat_chat_socket) {
        easychat_chat_socket = null;
    }
}

function onerror_easychatapp_socket() {
    console.log(
        "EasyChatApp socket connection break due to some internal server error."
    );
    easychat_chat_socket = null;
}

// var cursor = true;
// var speed = 220;

// setInterval(() => {
//    if(cursor) {
//      document.getElementById('cursor').style.opacity = 0;
//      cursor = false;
//    }else {
//      document.getElementById('cursor').style.opacity = 1;
//      cursor = true;
//    }
// }, speed);
